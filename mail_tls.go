package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// EASM-TLS-014: does the organisation's own mail server encrypt, and with a certificate that
// holds up? It greets the server as any sender would, asks for encryption and leaves. No
// message is offered.

// smtpWait is how long a mail server may take: many delay their greeting on purpose.
const smtpWait = 12 * time.Second

// smtpReply reads one reply, which can have several lines, and returns its code and text.
func smtpReply(r *bufio.Reader) (code string, lines []string, err error) {
	for range 100 {
		l, err := r.ReadSlice('\n')
		if err != nil {
			return "", nil, err // also a line longer than the buffer
		}
		s := strings.TrimRight(string(l), "\r\n")
		if len(s) < 3 || strings.Trim(s[:3], "0123456789") != "" {
			return "", nil, errors.New("not an SMTP reply")
		}
		if len(s) > 4 {
			lines = append(lines, s[4:])
		}
		if len(s) == 3 || s[3] != '-' {
			return s[:3], lines, nil
		}
	}
	return "", nil, errors.New("the SMTP reply does not end")
}

// mailTLS returns the certificate's details, or offered=false when the server has no STARTTLS.
// An error means nothing can be said: many networks block port 25, or answer it themselves.
func (p *Prober) mailTLS(ctx context.Context, host, ip string) (ti *TLSInfo, offered bool, err error) {
	c, err := p.conn(ctx, "tcp", ip, 25)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(max(smtpWait, p.cfg.Timeout)))
	r := bufio.NewReader(c)
	ask := func(cmd, want string) ([]string, error) {
		if cmd != "" {
			if _, err := io.WriteString(c, cmd+"\r\n"); err != nil {
				return nil, err
			}
		}
		code, lines, err := smtpReply(r)
		if err == nil && code != want {
			err = fmt.Errorf("the mail server answered %s", code)
		}
		return lines, err
	}
	if _, err := ask("", "220"); err != nil {
		return nil, false, err
	}
	caps, err := ask("EHLO easm-agent.invalid", "250")
	if err != nil {
		return nil, false, err
	}
	for _, l := range caps {
		if strings.EqualFold(strings.TrimSpace(l), "STARTTLS") {
			offered = true
		} else if strings.HasPrefix(strings.ToUpper(l), "XXXX") {
			return nil, false, errors.New("a firewall on the way hides what the mail server offers")
		}
	}
	if !offered {
		_, _ = io.WriteString(c, "QUIT\r\n")
		return nil, false, nil
	}
	if _, err := ask("STARTTLS", "220"); err != nil {
		return nil, true, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: p.roots, MinVersion: tls.VersionTLS12})
	err = tc.HandshakeContext(ctx)
	st := tc.ConnectionState()
	var bad *tls.CertificateVerificationError
	switch {
	case errors.As(err, &bad): // the handshake stops here, but says which certificate it refused
		st.PeerCertificates = bad.UnverifiedCertificates
	case oldTLSOnly(err):
		return &TLSInfo{Problem: mailOldTLS}, true, nil
	case err != nil:
		return nil, true, err
	default:
		_, _ = io.WriteString(tc, "QUIT\r\n")
	}
	ti, err = p.certInfo(host, st)
	return ti, true, err
}

// mailOldTLS is the TLSInfo.Problem of a server that has nothing newer than TLS 1.1.
const mailOldTLS = "old-version"

// oldTLSOnly reports whether a handshake that asked for TLS 1.2 or later failed because the
// server has only older versions: it refuses, or answers with an old one. crypto/tls has no
// typed error for either; TestMailServerWithOnlyOldTLS and TestOldTLSOnly notice a new wording.
func oldTLSOnly(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "tls: protocol version not supported") || strings.Contains(s, "tls: server selected unsupported protocol version")
}

// mailServers checks the domain's mail servers that are its own; a provider's are not contacted.
func (s *Scanner) mailServers(ctx context.Context, t *Target, results map[string]*HostResult, owned func(string) bool, d *activeData, pr *Prober,
	add func(key, kind, sev, host, detail string)) {
	rr := results[t.Domain]
	if rr == nil || rr.NX {
		return
	}
	var strict, strictKnown bool
	for _, mx := range rr.Records["MX"] {
		f := strings.Fields(mx)
		if len(f) != 2 || f[1] == "." || ctx.Err() != nil {
			continue
		}
		host := cleanName(f[1])
		if !t.hasOwnershipRules() && host != t.Domain && !strings.HasSuffix(host, "."+t.Domain) {
			continue // nothing says this server is theirs
		}
		ips, _, err := s.res.Addrs(ctx, host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if !owned(ip) || ctx.Err() != nil {
				continue
			}
			ti, offered, err := pr.mailTLS(ctx, host, ip)
			if err != nil {
				continue
			}
			if !strictKnown {
				txts, _, err := s.res.TXT(ctx, "_mta-sts."+t.Domain)
				if err != nil {
					return
				}
				strict, strictKnown = hasPrefixRecord(txts, "v=stsv1"), true
			}
			sev, what := mailTLSProblem(ti, offered, strict)
			d.scopes[netScope(ip, 25)] = true
			if what != "" {
				add(fmt.Sprintf("net:mail-server-tls:%s:25", netKeyIP(ip)), "mail-server-tls", sev, host, fmt.Sprintf("The mail server %s (%s) %s", host, ip, what))
			}
		}
	}
}

// mailTLSProblem words the finding. Ordinary senders encrypt without checking the certificate, so
// a bad one matters most where MTA-STS tells them to check it.
func mailTLSProblem(ti *TLSInfo, offered, strict bool) (sev, what string) {
	if !offered {
		return "medium", "does not offer encryption (STARTTLS), so mail sent to it can be read on the way."
	}
	if ti.Problem == "" {
		return "", ""
	}
	if ti.Problem == mailOldTLS {
		return "low", "only offers encryption older than TLS 1.2, which is out of date and weak. Up-to-date senders refuse it, so their mail may arrive unencrypted or not at all."
	}
	why := ti.ProblemText
	if ti.Problem == "expired" {
		why += " (on " + ti.NotAfter.UTC().Format("2006-01-02") + ")"
	}
	if strict {
		return "medium", "encrypts with a certificate that fails checks: " + why + ". The domain publishes MTA-STS, so senders that enforce it will refuse to deliver."
	}
	return "low", "encrypts with a certificate that fails checks: " + why + ". Senders that check certificates cannot tell it from an impostor."
}
