package main

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Domains a mail policy depends on. An SPF record hands the decision "may this server send as
// us?" to every domain it includes, and a DMARC record sends reports to the domains it names.
// When one of those domains lapses, whoever registers it inherits that trust.

// maxSPFNames caps how many other names one SPF evaluation looks up; a valid record needs
// at most 10.
const maxSPFNames = 40

// spfWalk is what following an SPF record's include, redirect, a: and mx: terms found.
type spfWalk struct {
	lookups    int             // DNS-querying terms (RFC 7208 section 4.6.4)
	ok         bool            // every included record could be read
	regOK      bool            // the registration of every outside domain is known
	broken     []string        // included names that publish no single SPF record
	lapsed     map[string]bool // registrable domains anyone can register
	held       map[string]bool // registered but withdrawn from DNS
	permissive string          // an included name whose own record lets every server pass
	seen       map[string]bool
}

// walkSPF follows a record. own is the target's registrable domain, whose registration is not
// in question. passes says whether a match inside this record makes the whole policy pass.
func (s *Scanner) walkSPF(ctx context.Context, w *spfWalk, own, record string, depth int, passes bool, reg map[string]regState) {
	if depth > 6 {
		return
	}
	hasAll := false
	for _, tok := range strings.Fields(record) {
		if strings.TrimLeft(tok, "+-~?") == "all" {
			hasAll = true
		}
	}
	for _, raw := range strings.Fields(record) {
		tok := strings.TrimLeft(raw, "+-~?")
		pass := passes && (tok == raw || strings.HasPrefix(raw, "+"))
		name, val, _ := strings.Cut(tok, ":")
		switch redirect, isRedirect := strings.CutPrefix(tok, "redirect="); {
		case tok == "all":
			return // receivers stop here: nothing after it is evaluated
		case isRedirect:
			if !hasAll { // redirect is ignored when the record has an all term
				w.lookups++
				s.followSPF(ctx, w, own, redirect, depth, passes, reg)
			}
		case name == "include":
			w.lookups++
			s.followSPF(ctx, w, own, val, depth, pass, reg)
		case name == "a" || name == "mx" || strings.HasPrefix(name, "a/") || strings.HasPrefix(name, "mx/"):
			w.lookups++
			host, _, _ := strings.Cut(val, "/")
			if pass && host != "" {
				s.spfRegistration(ctx, w, own, cleanName(host), reg)
			}
		case name == "ptr" || name == "exists":
			w.lookups++
		}
	}
}

// followSPF reads an included or redirected-to record.
func (s *Scanner) followSPF(ctx context.Context, w *spfWalk, own, target string, depth int, passes bool, reg map[string]regState) {
	target = cleanName(target)
	if target == "" || strings.Contains(target, "%") || w.seen[target] || len(w.seen) > maxSPFNames {
		return // a macro depends on the message, so it cannot be looked up
	}
	w.seen[target] = true
	txts, nx, err := s.res.TXT(ctx, target)
	if err != nil {
		w.ok = false
		return
	}
	recs := spfRecords(txts)
	if len(recs) != 1 {
		if nx && s.spfRegistration(ctx, w, own, target, reg) {
			return // reported as a lapsed domain
		}
		w.broken = append(w.broken, target)
		return
	}
	if passes && w.permissive == "" {
		for _, tok := range strings.Fields(recs[0]) {
			if tok == "all" || tok == "+all" {
				w.permissive = target
			}
		}
	}
	s.walkSPF(ctx, w, own, recs[0], depth+1, passes, reg)
}

// spfRegistration records an outside domain that is not, or no longer properly, registered.
func (s *Scanner) spfRegistration(ctx context.Context, w *spfWalk, own, name string, reg map[string]regState) bool {
	dom, ok := registrableOf(name)
	if !ok || dom == own || strings.Contains(name, "%") {
		return false
	}
	switch s.registration(ctx, dom, reg) {
	case regUnregistered:
		w.lapsed[dom] = true
		return true
	case regHeld:
		w.held[dom] = true
		return true
	case regUnknown:
		w.regOK = false
	}
	return false
}

// spfReferences checks everything an SPF record points at and adds what it finds for host.
func (s *Scanner) spfReferences(ctx context.Context, m *mailPosture, own, host, record string, reg map[string]regState) {
	w := &spfWalk{ok: true, regOK: true, lapsed: map[string]bool{}, held: map[string]bool{}, seen: map[string]bool{host: true}}
	s.walkSPF(ctx, w, own, record, 0, true, reg)
	if ctx.Err() != nil {
		return // cut short: say nothing either way
	}
	if w.lookups > 10 {
		m.add(host, "spf-too-many-lookups", "medium", fmt.Sprintf("the SPF record needs %d DNS lookups to evaluate; the limit is 10, and receivers treat anything over it as an error (SPF fails)", w.lookups))
	} else if w.ok {
		m.did(host, "spf-too-many-lookups")
	}
	switch {
	case len(w.lapsed) > 0:
		m.add(host, "spf-takeover", "high", fmt.Sprintf("the SPF record of %s trusts %s, which nobody has registered. Anyone can register it and then send mail that passes SPF as %s",
			host, strings.Join(sortedKeys(w.lapsed), ", "), host))
	case len(w.held) > 0:
		m.add(host, "spf-takeover", "medium", fmt.Sprintf("the SPF record of %s trusts %s, which is registered but no longer published in DNS (expired or on hold). If it lapses, anyone can register it and send mail that passes SPF as %s",
			host, strings.Join(sortedKeys(w.held), ", "), host))
	case w.ok && w.regOK:
		m.did(host, "spf-takeover")
	}
	if len(w.broken) > 0 {
		sort.Strings(w.broken)
		m.add(host, "spf-broken-include", "medium", fmt.Sprintf("the SPF record of %s includes %s, where there is no valid SPF record. Receivers that reach it treat the whole policy as an error, so SPF stops protecting %s and genuine mail may be refused",
			host, strings.Join(w.broken, ", "), host))
	} else if w.ok {
		m.did(host, "spf-broken-include")
	}
	if w.permissive != "" {
		m.add(host, "spf-permissive", "high", fmt.Sprintf("the SPF record of %s includes %s, whose own record ends in +all, so any host may send as %s", host, w.permissive, host))
	} else if !w.ok {
		delete(m.checked, host+"|spf-permissive") // an unread include might be the permissive one
	}
}

// reportDomains lists the domains a DMARC record sends reports to (rua and ruf).
func reportDomains(record string) []string {
	set := map[string]bool{}
	for _, part := range strings.Split(record, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "rua" && k != "ruf" {
			continue
		}
		for _, uri := range strings.Split(v, ",") {
			u, err := url.Parse(strings.ToLower(strings.TrimSpace(uri)))
			if err != nil || u.Scheme != "mailto" {
				continue
			}
			addr, _, _ := strings.Cut(u.Opaque, "!") // "!10m" is a size limit
			if _, dom, ok := strings.Cut(addr, "@"); ok {
				if _, valid := registrableOf(dom); valid {
					set[cleanName(dom)] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

// dmarcReferences checks the outside domains that receive the DMARC reports.
func (s *Scanner) dmarcReferences(ctx context.Context, m *mailPosture, own, root string, txts []string, reg map[string]regState) {
	var lapsed, refused []string
	regOK, authOK := true, true
	for _, t := range dmarcRecords(txts) {
		for _, dom := range reportDomains(t) {
			org, _ := registrableOf(dom)
			if org == own {
				continue
			}
			switch s.registration(ctx, org, reg) {
			case regUnknown:
				regOK = false
				continue
			case regUnregistered:
				lapsed = append(lapsed, dom)
				continue
			case regHeld:
				continue
			}
			// The receiver must agree to take reports for another domain (RFC 7489 section 7.1).
			auth, _, err := s.res.TXT(ctx, root+"._report._dmarc."+dom)
			if err != nil {
				authOK = false
			} else if !hasPrefixRecord(auth, "v=dmarc1") {
				refused = append(refused, dom)
			}
		}
	}
	if len(lapsed) > 0 {
		m.add(root, "dmarc-report-takeover", "medium", fmt.Sprintf("the DMARC record sends its reports to %s, on a domain nobody has registered. Anyone who registers it receives the reports, which list the servers that send mail as %s, and you do not", strings.Join(dedupe(lapsed), ", "), root))
	} else if regOK {
		m.did(root, "dmarc-report-takeover")
	}
	if len(refused) > 0 {
		m.add(root, "dmarc-reports-refused", "low", fmt.Sprintf("the DMARC record sends its reports to %s, which does not publish the record that accepts them (%s._report._dmarc.%s), so most receivers will not send any", strings.Join(dedupe(refused), ", "), root, refused[0]))
	} else if regOK && authOK {
		m.did(root, "dmarc-reports-refused")
	}
}
