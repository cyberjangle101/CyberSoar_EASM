package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/miekg/dns"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func labListener(t *testing.T, banner string) string {
	ip, port := listen(t, banner)
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

func labClosedPort(t *testing.T) string {
	return net.JoinHostPort("127.0.0.1", fmt.Sprint(closedPort(t)))
}

// TestLab starts the whole application against a made-up company ("acme-corp.test")
// with realistic weaknesses, so a person or a browser script can try the web interface.
// It only runs when EASM_LAB=1 and stops when the file lab.stop appears in labDir().
func TestLab(t *testing.T) {
	if os.Getenv("EASM_LAB") == "" {
		t.Skip("set EASM_LAB=1 to run the interactive lab")
	}
	e := newWebEnv(t)
	h := e.harness
	d := h.dns
	for _, rr := range []string{
		"acme-corp.test. 60 IN A 203.0.113.10",
		`acme-corp.test. 60 IN TXT "v=spf1 include:_spf.acme-corp.test include:_spf.lapsed-mailer.test ~all"`,
		"acme-corp.test. 60 IN MX 10 mail.acme-corp.test.",
		"acme-corp.test. 60 IN NS ns1.acme-corp.test.",
		"www.acme-corp.test. 60 IN A 203.0.113.10",
		"mail.acme-corp.test. 60 IN A 203.0.113.11",
		"vpn.acme-corp.test. 60 IN A 203.0.113.20",
		"dev.acme-corp.test. 60 IN A 198.51.100.7",
		"api.acme-corp.test. 60 IN A 203.0.113.30",
		"intranet.acme-corp.test. 60 IN A 10.0.0.5",
		"staging.acme-corp.test. 60 IN CNAME acme-staging.herokuapp.com.",
		"old-shop.acme-corp.test. 60 IN CNAME shop-legacy.example.net.",
		"k2._domainkey.acme-corp.test. 60 IN CNAME dkim.old-newsletter.test.",
		`_dmarc.acme-corp.test. 60 IN TXT "v=DMARC1; p=none"`,
	} {
		d.add(t, rr)
	}
	d.addIP(t, "203.0.113.10", 64500, "203.0.113.0/24", "ACME-NET")
	d.addIP(t, "203.0.113.11", 64500, "203.0.113.0/24", "ACME-NET")
	d.addIP(t, "203.0.113.20", 64500, "203.0.113.0/24", "ACME-NET")
	d.addIP(t, "203.0.113.30", 64500, "203.0.113.0/24", "ACME-NET")
	d.addIP(t, "198.51.100.7", 64999, "198.51.100.0/24", "CHEAP-HOSTING-LTD")
	h.src.addCert("acme-corp.test", "www.acme-corp.test", "mail.acme-corp.test")
	h.src.addCert("jira.acme-corp.test", "vpn.acme-corp.test", "dev.acme-corp.test") // jira no longer resolves
	h.src.addAnubis("api.acme-corp.test", "staging.acme-corp.test", "old-shop.acme-corp.test", "intranet.acme-corp.test")
	h.intel.idb["203.0.113.10"] = idbBody("203.0.113.10", []int{80, 443}, nil, nil)
	h.intel.idb["203.0.113.20"] = idbBody("203.0.113.20", []int{443, 3389, 445}, []string{"CVE-2019-0708", "CVE-2020-0796"}, []string{"eol-os", "self-signed"})
	h.intel.idb["198.51.100.7"] = idbBody("198.51.100.7", []int{22, 3306, 9200}, []string{"CVE-2021-44228"}, []string{"database"})
	h.intel.idb["203.0.113.30"] = idbBody("203.0.113.30", []int{443, 8443}, nil, nil)
	h.intel.rdap["acme-corp.test"] = rdapBody(time.Now().Add(12 * 24 * time.Hour))

	// slowco.test: a domain whose certificate search takes 90s, so pausing a scan or
	// restarting it with active checks can be tried while it runs.
	d.add(t, "slowco.test. 60 IN A 203.0.113.40")
	d.addIP(t, "203.0.113.40", 64500, "203.0.113.0/24", "ACME-NET")
	h.src.addCert("slowco.test", "www.slowco.test")
	h.src.mu.Lock()
	h.src.crtDelay = map[string]time.Duration{"slowco.test": 90 * time.Second}
	h.src.mu.Unlock()

	// initech.test: the v1.9.20 sources (switched on in Settings by uat\sources.ps1). ip.thc.org alone
	// knows files.initech.test; the Wayback Machine kept an .env and a database dump; and a recently
	// certified initech-login.test, with mail and a web site, imitates the brand.
	for _, rr := range []string{
		"initech.test. 60 IN A 203.0.113.50",
		"initech.test. 60 IN NS ns1.initech.test.",
		"www.initech.test. 60 IN A 203.0.113.50",
		"files.initech.test. 60 IN A 203.0.113.51",
		"initech-login.test. 60 IN NS ns.evil.test.",
		"initech-login.test. 60 IN MX 10 mx.initech-login.test.",
		"initech-login.test. 60 IN A 203.0.113.99",
	} {
		d.add(t, rr)
	}
	d.addIP(t, "203.0.113.50", 64500, "203.0.113.0/24", "ACME-NET")
	d.addIP(t, "203.0.113.51", 64500, "203.0.113.0/24", "ACME-NET")
	h.src.addCert("initech.test", "www.initech.test")
	h.src.addRecentCert("initech-login.test", "www.initech-login.test")
	h.src.addTHC("files.initech.test", "unrelated.example.test")
	h.src.addArchived("https://www.initech.test/.env", "https://www.initech.test/backup/db.sql.gz", "https://www.initech.test/about.html")

	// Threat lists, switched on in Settings by uat\sources.ps1: files.initech.test points at a listed
	// botnet server, and the ransomware list has a claim about "Initech Corp.".
	fs := newFeedServer(t)
	fs.body[feedFeodo] = []byte(`[{"ip_address":"203.0.113.51","port":443,"status":"online","last_online":"2026-12-24","malware":"Emotet"}]`)
	d.add(t, "go.initech.test. 60 IN CNAME track.evil-cdn.example.") // evil-cdn.example is on the malicious-domain list
	d.add(t, "track.evil-cdn.example. 60 IN A 203.0.113.50")
	h.src.addCert("go.initech.test")
	h.eng.feeds.urls = fs.urls()

	// "Confirm via active scan" reaches the lab's made-up internet hosts through local
	// listeners: vpn's SMB port answers (no banner, like real SMB), its RDP port is
	// closed, and dev's SSH port sends a banner. Nothing outside this machine is contacted.
	smb, closed := labListener(t, ""), labClosedPort(t)
	ssh := labListener(t, "SSH-2.0-OpenSSH_7.4 (lab)\r\n")
	route := map[string]string{"203.0.113.20:445": smb, "203.0.113.20:3389": closed, "198.51.100.7:22": ssh}
	oldDial := dialService
	defer func() { dialService = oldDial }()
	dialService = func(ctx context.Context, addr string) (net.Conn, error) {
		if to, ok := route[addr]; ok {
			addr = to
		} else {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
		}
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", addr)
	}

	// Active checks reach the lab only: acme-corp.test's mail server encrypts, but with TLS 1.0.
	l := &webLab{t: t, h: h, ca: newTestCA(t), routes: map[string]string{}}
	old := l.ca.leaf(t, -time.Hour, 90*24*time.Hour, "mail.acme-corp.test")
	l.smtpLab("203.0.113.11", []string{"STARTTLS"}, &old, tls.VersionTLS10)
	l.setProber()
	l.serve("203.0.113.50", 80, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path { // www.initech.test loads polyfill.io and an old library, and runs an open Ollama
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<title>Initech</title><script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script><script src="https://cdn.fine.example/npm/vue@2.6.10/vue.js"></script>`)
		case "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"models":[{"name":"llama","digest":"abc"}]}`)
		default:
			http.NotFound(w, r)
		}
	}), nil, 0)

	ln, err := net.Listen("tcp", "127.0.0.1:18100")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: e.web.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.eng.Run(ctx)
	dir := labDir()
	_ = os.Remove(filepath.Join(dir, "lab.stop"))
	_ = os.WriteFile(filepath.Join(dir, "lab.setup-code"), []byte(e.web.SetupCode()), 0o600) // nosemgrep: go.lang.security.bad_tmp.bad-tmp-file-creation -- the opt-in lab (EASM_LAB=1) hands its throwaway setup code to the UAT scripts, like its other control files
	_ = os.WriteFile(filepath.Join(dir, "lab.ready"), []byte("ready"), 0o600)
	for i := 0; i < 2400; i++ { // up to 40 minutes
		var b strings.Builder
		for i, m := range h.smtp.all() {
			fmt.Fprintf(&b, "=== mail %d ===\n%s\n", i+1, m)
		}
		_ = os.WriteFile(filepath.Join(dir, "lab-mails.txt"), []byte(b.String()), 0o600)
		if _, err := os.Stat(filepath.Join(dir, "lab.mutate")); err == nil {
			_ = os.Remove(filepath.Join(dir, "lab.mutate"))
			// A week later: a new forgotten host appears, RDP is closed, a database port opens, a certificate is issued.
			d.add(t, "payments.acme-corp.test. 60 IN A 198.51.100.99")
			d.addIP(t, "198.51.100.99", 64999, "198.51.100.0/24", "CHEAP-HOSTING-LTD")
			h.src.addCert("payments.acme-corp.test", "pay.acme-corp.test")
			h.intel.idb["203.0.113.20"] = idbBody("203.0.113.20", []int{443, 445}, []string{"CVE-2019-0708", "CVE-2020-0796"}, []string{"eol-os"})
			h.intel.idb["203.0.113.30"] = idbBody("203.0.113.30", []int{443, 8443, 6379}, nil, nil)
			d.remove("www.acme-corp.test.", dns.TypeA)
		}
		if _, err := os.Stat(filepath.Join(dir, "lab.stop")); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

// labDir is where the lab exchanges control files with the UAT scripts: $EASM_LAB_DIR, or /tmp.
func labDir() string {
	if d := os.Getenv("EASM_LAB_DIR"); d != "" {
		return d
	}
	return "/tmp"
}
