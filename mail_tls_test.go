package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// smtpLab is a mail server: caps are its EHLO lines, cert is used after STARTTLS.
func (l *webLab) smtpLab(ip string, caps []string, cert *tls.Certificate) *atomic.Int32 {
	var seen atomic.Int32
	l.tcpService(ip, 25, func(c net.Conn) {
		seen.Add(1)
		_, _ = fmt.Fprint(c, "220-mail.lab ESMTP\r\n220 ready\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO "):
				for _, x := range caps {
					_, _ = fmt.Fprintf(c, "250-%s\r\n", x)
				}
				_, _ = fmt.Fprint(c, "250 HELP\r\n")
			case cmd == "STARTTLS" && cert != nil:
				_, _ = fmt.Fprint(c, "220 go ahead\r\n")
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}).Handshake()
				return
			case cmd == "QUIT":
				return
			default:
				l.t.Errorf("the check sent %q", line)
				return
			}
		}
	})
	return &seen
}

func TestMailServerTLS(t *testing.T) {
	const ip = "203.0.113.12" // mail.example.test, the MX
	run := func(t *testing.T, sts bool, caps []string, cert func(l *webLab) *tls.Certificate) (*webLab, *Target) {
		l := newWebLab(t)
		st, _ := l.h.store.LoadSettings()
		st.ActiveServices = true
		l.h.saveSettings(st)
		l.setProber()
		l.h.dns.addIP(t, ip, 64500, "203.0.113.0/24", "EXAMPLE-NET")
		if !sts {
			l.h.dns.remove("_mta-sts.example.test.", 16)
		}
		l.smtpLab(ip, caps, cert(l))
		tg := l.h.addTarget("example.test", "AS64500")
		l.h.scanN(tg.ID, 1)
		return l, tg
	}
	starttls := []string{"SIZE 1000", "STARTTLS"}
	leaf := func(before, after time.Duration, name string) func(*webLab) *tls.Certificate {
		return func(l *webLab) *tls.Certificate { c := l.ca.leaf(l.t, before, after, name); return &c }
	}
	none := func(*webLab) *tls.Certificate { return nil }
	for _, c := range []struct {
		name, sev, text string
		sts             bool
		caps            []string
		cert            func(*webLab) *tls.Certificate
	}{
		{"healthy", "", "", true, starttls, leaf(-time.Hour, 90*24*time.Hour, "mail.example.test")},
		{"plain", "medium", "does not offer encryption", true, []string{"SIZE 1000"}, none},
		{"hidden", "", "", true, []string{"XXXXXXXA"}, none}, // a firewall rewrote the answer: nothing can be said
		{"expired", "low", "has expired (on ", false, starttls, leaf(-72*time.Hour, -time.Hour, "mail.example.test")},
		{"wrong name", "medium", "publishes MTA-STS", true, starttls, leaf(-time.Hour, 90*24*time.Hour, "other.example.test")},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, tg := run(t, c.sts, c.caps, c.cert)
			f := l.findingFor("mail-server-tls", ip)
			if (f != nil) != (c.sev != "") || f != nil && (f.Severity != c.sev || f.Host != "mail.example.test" || !strings.Contains(f.Detail, c.text)) {
				t.Fatalf("got %+v", f)
			}
			if c.name != "plain" {
				return
			}
			fixed := l.routes[ip+":25"]
			delete(l.routes, ip+":25") // port 25 blocked: nothing is known
			l.h.scanN(tg.ID, 1)
			if l.findingFor("mail-server-tls", ip) == nil {
				t.Errorf("an unreachable mail server closed the finding (%s)", fixed)
			}
			good := l.ca.leaf(t, -time.Hour, 90*24*time.Hour, "mail.example.test")
			l.smtpLab(ip, starttls, &good)
			l.h.scanN(tg.ID, 1)
			if f := l.findingFor("mail-server-tls", ip); f != nil {
				t.Errorf("still open after the fix: %s", f.Detail)
			}
		})
	}
}

// Without ownership rules, a mail provider's server is never contacted; the domain's own is.
func TestMailServerOfAProviderIsLeftAlone(t *testing.T) {
	l := newWebLab(t)
	st, _ := l.h.store.LoadSettings()
	st.ActiveServices = true
	l.h.saveSettings(st)
	l.setProber()
	l.h.dns.add(t, "example.test. 60 IN MX 20 mx.provider.test.")
	l.h.dns.add(t, "mx.provider.test. 60 IN A 198.51.100.25")
	theirs := l.smtpLab("198.51.100.25", nil, nil)
	ours := l.smtpLab("203.0.113.12", nil, nil)
	tg := l.h.addTarget("example.test", "")
	l.h.scanN(tg.ID, 1)
	if theirs.Load() != 0 || ours.Load() == 0 {
		t.Errorf("connections: provider %d, own %d", theirs.Load(), ours.Load())
	}
}

func TestDKIMTakeover(t *testing.T) {
	h := newHarness(t)
	h.dns.add(t, "good-mail.test. 60 IN A 198.51.100.1")
	h.dns.add(t, `key.good-mail.test. 60 IN TXT "v=DKIM1; k=rsa; p=AAAA"`)
	h.intel.rdap["held-mail.test"] = rdapBody(time.Now().Add(-5 * 24 * time.Hour))
	for domain, c := range map[string][2]string{
		"lapsed.test": {"key.lapsed-mail.test", "high"},
		"held.test":   {"key.held-mail.test", "medium"},
		"fine.test":   {"key.good-mail.test", ""},
		"own.test":    {"key.own.test", ""},
	} {
		mailDomain(t, h, domain, []string{"v=spf1 -all"}, "v=DMARC1; p=reject; rua=mailto:d@"+domain, "v=DKIM1; k=rsa; p=AAAA")
		h.dns.add(t, "k1._domainkey."+domain+". 60 IN CNAME "+c[0]+".")
		tg := h.addTarget(domain, "")
		h.scan(tg.ID)
		f, open := emailCodes(t, h, domain)["dkim-takeover"]
		if open != (c[1] != "") || f.Severity != c[1] && open {
			t.Errorf("%s: open=%v %+v", domain, open, f)
		}
		if domain == "lapsed.test" {
			h.dns.remove("k1._domainkey.lapsed.test.", 5)
			h.scan(tg.ID)
			if _, open := emailCodes(t, h, domain)["dkim-takeover"]; open {
				t.Error("still open after the alias was deleted")
			}
		}
	}
}
