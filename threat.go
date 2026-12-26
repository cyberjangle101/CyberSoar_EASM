package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Threat intelligence that is matched on this machine.
//
// Public lists of attacker infrastructure and of ransomware victims are downloaded like
// the other bulk feeds (feeds.go) and compared here with the names and addresses the
// agent already knows. Nothing about the monitored organisation is sent to anyone.
//
//   - Feodo Tracker (abuse.ch): addresses of botnet command-and-control servers;
//   - Spamhaus DROP: networks taken over or run by criminals;
//   - IPsum: addresses on three or more public blacklists (a second opinion only, trust.go);
//   - OpenPhish: phishing pages (non-commercial terms, so off by default);
//   - RansomLook: what ransomware groups post on their leak sites.
//
// threat_more.go adds more lists.
//
// The first two and OpenPhish are curated lists of confirmed abuse, so a match is a
// finding of its own (listed-malicious). IPsum only counts how many lists name an address,
// and also catches harmless scanners, so it only supports the ip-flagged finding.

const (
	feedIPsum  = "feed-ipsum"
	feedDROP   = "feed-spamhaus-drop"
	feedFeodo  = "feed-feodo"
	feedPhish  = "feed-openphish"
	feedRansom = "feed-ransomlook"
)

// threatFeeds are the threat lists, in the order the Threat intelligence page shows them.
var threatFeeds = []string{feedFeodo, feedC2Intel, feedDROP, feedDROP6, feedASNDROP, feedIPsum, feedDomains, feedPhish, feedRansom, feedKEV, feedMetasploit, feedNuclei, feedTor}

// threatListMaxAge is how old a list of attacker addresses may get before it no longer
// raises or closes findings: addresses change hands within days.
const threatListMaxAge = 3 * 24 * time.Hour

// ransomWindowDays is how far back leak-site posts are read.
const ransomWindowDays = 90

// C2Entry is one botnet command-and-control server from Feodo Tracker.
type C2Entry struct {
	IP         string `json:"ip"`
	Port       int    `json:"p,omitempty"`
	Malware    string `json:"m,omitempty"`
	LastOnline string `json:"l,omitempty"`
}

// DropNet is one network from the Spamhaus DROP list.
type DropNet struct {
	CIDR string `json:"c"`
	SBL  string `json:"s,omitempty"` // Spamhaus record number
	net  netip.Prefix
}

// RansomClaim is one post on a ransomware group's leak site. Only who, whom and when are
// kept: never the post's text or its link, which leads to stolen data.
type RansomClaim struct {
	Group   string   `json:"group"`
	Victim  string   `json:"victim"`
	Date    string   `json:"date"`               // YYYY-MM-DD
	Domains []string `json:"domains,omitempty"`  // host names in the victim's name
	Mention []string `json:"mentions,omitempty"` // host names only in the post's text
}

// threatText makes a string from a feed safe to keep and show: one line, no control or
// invisible formatting characters, bounded.
func threatText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return clip(strings.Join(strings.Fields(s), " "), n)
}

// ---------------------------------------------------------------- parsers

// parseIPsum reads a list of addresses, one per line. A body that is mostly something else,
// or far too short, is refused: it is an error page or a truncated file.
func parseIPsum(body []byte) ([]string, error) {
	var out []string
	bad := 0
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		a, err := netip.ParseAddr(strings.Fields(l)[0]) // levels/*.txt hold the address alone, ipsum.txt adds a count
		if err != nil || a.Zone() != "" {
			bad++
			continue
		}
		out = append(out, a.Unmap().String())
	}
	if len(out) < 500 || bad > len(out)/10 {
		return nil, fmt.Errorf("IPsum has only %d usable addresses (%d other lines)", len(out), bad)
	}
	return out, nil
}

// parseDROP reads the Spamhaus DROP list: one JSON object per line, the last of which says
// how many records there are, so a file cut short is noticed.
func parseDROP(body []byte) ([]DropNet, error) { return parseDROPMin(body, 50) }

func parseDROPMin(body []byte, least int) ([]DropNet, error) {
	var out []DropNet
	records, seen := -1, 0
	for _, l := range strings.Split(string(body), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		var e struct {
			CIDR    string `json:"cidr"`
			SBL     string `json:"sblid"`
			Type    string `json:"type"`
			Records *int   `json:"records"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			return nil, errors.New("the DROP list is not in the expected format")
		}
		if e.Type == "metadata" {
			if e.Records != nil {
				records = *e.Records
			}
			continue
		}
		seen++
		p, err := netip.ParsePrefix(e.CIDR)
		// Nothing wider than a /8 can be a single abusive network: one bad line must not flag half the internet.
		if err != nil || p.Bits() < 8 {
			continue
		}
		out = append(out, DropNet{CIDR: p.Masked().String(), SBL: threatText(e.SBL, 20)})
	}
	if records < 0 || seen != records || len(out) < least {
		return nil, fmt.Errorf("the DROP list looks incomplete: %d networks, %d announced", len(out), records)
	}
	return out, nil
}

// parseFeodo reads Feodo Tracker's JSON blocklist. After a takedown the list can be empty,
// so any well-formed list is accepted.
func parseFeodo(body []byte) ([]C2Entry, error) {
	var in []struct {
		IP         string  `json:"ip_address"`
		Port       flexInt `json:"port"`
		Malware    string  `json:"malware"`
		LastOnline string  `json:"last_online"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in == nil {
		return nil, errors.New("the Feodo Tracker list is not in the expected format")
	}
	out := []C2Entry{}
	for _, e := range in {
		a, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		if err != nil || a.Zone() != "" {
			continue
		}
		out = append(out, C2Entry{IP: a.Unmap().String(), Port: int(e.Port), Malware: threatText(e.Malware, 40), LastOnline: dayOf(e.LastOnline)})
	}
	if len(in) > 0 && len(out) == 0 {
		return nil, errors.New("the Feodo Tracker list has no usable address")
	}
	return out, nil
}

// parsePhish reads a list of phishing addresses, one URL per line, into host -> one example.
func parsePhish(body []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, l := range strings.Split(string(body), "\n") {
		u, err := url.Parse(strings.TrimSpace(l))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		h := cleanHost(u.Hostname())
		if h == "" || out[h] != "" {
			continue
		}
		// The query often carries the victim's own address, so only the path is kept.
		out[h] = threatText(u.Scheme+"://"+h+u.EscapedPath(), 300)
	}
	if len(out) < 10 {
		return nil, fmt.Errorf("the phishing list has only %d usable addresses", len(out))
	}
	return out, nil
}

// cleanHost normalises a host name or address from outside ("" when it is neither).
func cleanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	if len(h) > 253 || !dnsNameRe.MatchString(h) {
		return ""
	}
	return h
}

// dayOf returns the date part of a timestamp such as "2026-12-24 10:11:12.5" ("" when there is none).
func dayOf(ts string) string {
	if len(ts) >= 10 {
		if _, err := time.Parse("2006-01-02", ts[:10]); err == nil {
			return ts[:10]
		}
	}
	return ""
}

// hostInText finds host names written in running text.
var hostInText = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,24}\b`)

// schemeRe is dropped from victim names, so a name given as an address never becomes a link.
var schemeRe = regexp.MustCompile(`(?i)\b[a-z]{2,10}://`)

// domainsIn lists the registrable domains named in a text, at most limit.
func domainsIn(s string, limit int) []string {
	var out []string
	for _, h := range hostInText.FindAllString(s, 50) {
		reg, ok := registrableOf(h)
		if !ok || containsStr(out, reg) {
			continue
		}
		if out = append(out, reg); len(out) == limit {
			break
		}
	}
	return out
}

// parseRansomLook reads RansomLook's list of recent leak-site posts, newest first.
func parseRansomLook(body []byte) ([]RansomClaim, error) {
	var in []struct {
		Title       string `json:"post_title"`
		Group       string `json:"group_name"`
		Discovered  string `json:"discovered"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("the RansomLook list is not in the expected format")
	}
	var out []RansomClaim
	seen := map[string]bool{}
	for _, e := range in {
		c := RansomClaim{Group: threatText(e.Group, 60), Victim: threatText(schemeRe.ReplaceAllString(e.Title, ""), 120), Date: dayOf(e.Discovered)}
		if c.Group == "" || c.Victim == "" || c.Date == "" || seen[c.key()] {
			continue
		}
		seen[c.key()] = true
		c.Domains = domainsIn(c.Victim, 5)
		for _, d := range domainsIn(e.Description, 10) {
			if !containsStr(c.Domains, d) {
				c.Mention = append(c.Mention, d)
			}
		}
		out = append(out, c)
	}
	if len(out) < 20 {
		return nil, fmt.Errorf("RansomLook lists only %d usable posts", len(out))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date > out[j].Date })
	return out, nil
}

// key identifies a claim across downloads.
func (c RansomClaim) key() string { return strings.ToLower(c.Group + ":" + c.Victim) }

// ---------------------------------------------------------------- lookups (safe on nil and empty)

// threatFeedCurrent reports whether a threat list is recent enough to act on.
func (f *Feeds) threatFeedCurrent(name string) bool {
	if f == nil {
		return false
	}
	at := f.Loaded(name)
	return !at.IsZero() && time.Since(at) < threatListMaxAge
}

// C2 returns the Feodo Tracker entry for an address.
func (f *Feeds) C2(ip string) (C2Entry, bool) {
	if !f.threatFeedCurrent(feedFeodo) {
		return C2Entry{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.feodo[ip]
	return e, ok
}

// dropFeedFor is the DROP list that covers an address.
func dropFeedFor(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().Is6() {
		return feedDROP6
	}
	return feedDROP
}

// Drop returns the Spamhaus DROP network an address belongs to.
func (f *Feeds) Drop(ip string) (DropNet, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !f.threatFeedCurrent(dropFeedFor(ip)) {
		return DropNet{}, false
	}
	a = a.Unmap()
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.drop
	if a.Is6() {
		list = f.drop6
	}
	for _, n := range list {
		if n.net.Contains(a) {
			return n, true
		}
	}
	return DropNet{}, false
}

// Blacklisted reports whether an address is on three or more public blacklists (IPsum).
func (f *Feeds) Blacklisted(ip string) bool {
	if !f.threatFeedCurrent(feedIPsum) {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ipsum[ip]
}

// Phishing returns the phishing pages listed on root or any name under it, as host -> example.
func (f *Feeds) Phishing(root string) map[string]string {
	out := map[string]string{}
	if !f.threatFeedCurrent(feedPhish) {
		return out
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for h, u := range f.phish {
		if underDomain(h, root) {
			out[h] = u
		}
	}
	return out
}

// Claims returns the ransomware claims of the last days days, newest first.
func (f *Feeds) Claims(days int) []RansomClaim {
	if f == nil {
		return nil
	}
	since := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []RansomClaim
	for _, c := range f.claims {
		if c.Date >= since {
			out = append(out, c)
		}
	}
	return out
}

// underDomain reports whether host is domain or a name under it.
func underDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// installThreat makes a parsed threat list the one in use. The caller holds f.mu.
func (f *Feeds) installThreat(name string, data json.RawMessage) error {
	switch name {
	case feedIPsum:
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.ipsum = make(map[string]bool, len(list))
		for _, ip := range list {
			f.ipsum[ip] = true
		}
	case feedDROP, feedDROP6:
		var list, nets []DropNet
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		for _, n := range list {
			if p, err := netip.ParsePrefix(n.CIDR); err == nil {
				n.net = p.Masked()
				nets = append(nets, n)
			}
		}
		if name == feedDROP6 {
			f.drop6 = nets
		} else {
			f.drop = nets
		}
	case feedASNDROP:
		var list []ASNDrop
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.asnDrop = make(map[int]ASNDrop, len(list))
		for _, e := range list {
			f.asnDrop[e.ASN] = e
		}
	case feedDomains:
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.domains = list
	case feedC2Intel:
		m := map[string]string{}
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		f.c2intel = m
	case feedMetasploit:
		m := map[string]ExploitModule{}
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		f.metasploit = m
	case feedNuclei:
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.nuclei = list
	case feedRetire:
		var libs []RetireLib
		if err := json.Unmarshal(data, &libs); err != nil {
			return err
		}
		f.retire = compileJSRules(libs)
	case feedFeodo:
		var list []C2Entry
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.feodo = map[string]C2Entry{}
		for _, e := range list {
			f.feodo[e.IP] = e
		}
	case feedPhish:
		m := map[string]string{}
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		f.phish = m
	case feedRansom:
		var list []RansomClaim
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		f.claims = list
	}
	return nil
}

// ---------------------------------------------------------------- matching ransomware claims

// companyWords are words that say what kind of company it is, not which one.
var companyWords = map[string]bool{"inc": true, "incorporated": true, "llc": true, "llp": true, "lp": true, "ltd": true, "limited": true, "plc": true,
	"corp": true, "corporation": true, "co": true, "company": true, "gmbh": true, "ag": true, "kg": true, "se": true, "sa": true, "sas": true, "sarl": true,
	"srl": true, "spa": true, "bv": true, "nv": true, "ab": true, "as": true, "oy": true, "pty": true, "pvt": true, "group": true, "holding": true,
	"holdings": true, "the": true, "and": true}

// companyName reduces a victim's name to what identifies it: "Acme Corp, Inc." becomes "acme".
func companyName(s string) string {
	// S.A., B.V. and the like: joined first, so the letters are read as one word.
	words := strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(s, ".", "")), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var keep []string
	for _, w := range words {
		if !companyWords[w] {
			keep = append(keep, w)
		}
	}
	return strings.Join(keep, "")
}

// How a claim matched.
const (
	claimByDomain  = "domain"  // the victim is given as the domain itself
	claimByMention = "mention" // the post's text names the domain
	claimByName    = "name"    // the victim's name is the brand name
)

// matchClaim says whether a claim is about the owner of root, and why. words are root's
// brand words (brandwatch.go). A name must match as a whole: "Acme Dental" is not "Acme".
func matchClaim(c RansomClaim, root string, words []string) string {
	reg, ok := registrableOf(root)
	if !ok {
		reg = root
	}
	if containsStr(c.Domains, reg) {
		return claimByDomain
	}
	if containsStr(c.Mention, reg) {
		return claimByMention
	}
	name := companyName(c.Victim)
	for _, w := range words {
		if name == w {
			return claimByName
		}
		for _, d := range c.Domains { // acme.fr, when you monitor acme.com
			if l, _, ok := splitRegistrable(d); ok && strings.ReplaceAll(l, "-", "") == w {
				return claimByName
			}
		}
	}
	return ""
}

type claimMatch struct {
	RansomClaim
	How string
}

// ransomClaims finds the claims that concern one target. A claim that only matches by name
// would match every domain that shares the brand, so it goes to the first of them.
func (s *Scanner) ransomClaims(t *Target) []claimMatch {
	extra := s.cfg.Discover.BrandWords
	words := brandWords(t.Domain, extra)
	var out []claimMatch
	var targets []*Target
	for _, c := range s.feeds.Claims(ransomWindowDays) {
		how := matchClaim(c, t.Domain, words)
		if how == "" {
			continue
		}
		if how == claimByName {
			if targets == nil {
				targets, _ = s.store.ListTargets()
				sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID }) // the oldest keeps it when more are added
			}
			if first := firstClaimed(c, targets, extra); first != "" && first != t.Domain {
				continue
			}
		}
		out = append(out, claimMatch{c, how})
	}
	return out
}

// firstClaimed is the monitored domain a claim is reported on: one it names, else the first with that name.
func firstClaimed(c RansomClaim, targets []*Target, extra []string) string {
	first := ""
	for _, o := range targets {
		switch matchClaim(c, o.Domain, brandWords(o.Domain, extra)) {
		case claimByDomain, claimByMention:
			return o.Domain
		case claimByName:
			if first == "" {
				first = o.Domain
			}
		}
	}
	return first
}

// ---------------------------------------------------------------- findings

// threatData is what this scan could match against the threat lists.
type threatData struct {
	hostsBy map[string][]string // public address -> names that point at it
	claims  []claimMatch
	phish   map[string]string
	on      map[string]bool // lists switched on
	current map[string]bool // lists switched on and recent enough to act on
	asns    map[string]*ASNInfo
	aliases map[string][]string // name -> the names its CNAME points at
	names   []string            // the domain and its live names
}

// gatherThreats prepares the matching; it reads memory and the database, never the network.
func (s *Scanner) gatherThreats(t *Target, hosts []string, results map[string]*HostResult, wildcard map[string]struct{}, asns map[string]*ASNInfo) *threatData {
	in := s.cfg.Intel
	d := &threatData{hostsBy: map[string][]string{}, current: map[string]bool{}, asns: asns, aliases: map[string][]string{}, names: []string{t.Domain},
		on: map[string]bool{feedFeodo: in.Feodo, feedDROP: in.DROP, feedDROP6: in.DROP, feedASNDROP: in.DROP, feedPhish: in.OpenPhish, feedDomains: in.Domains, feedC2Intel: in.C2Intel}}
	for name, on := range d.on {
		d.current[name] = on && s.feeds.threatFeedCurrent(name)
	}
	for _, h := range hosts {
		hr := results[h]
		if hr == nil {
			continue
		}
		if !hr.NX && len(hr.Records) > 0 {
			d.names = append(d.names, h)
			d.aliases[h] = hr.cnames()
		}
		for _, rt := range []string{"A", "AAAA"} {
			for _, ip := range hr.Records[rt] {
				if _, w := wildcard[ip]; !w && publicIP(ip) {
					d.hostsBy[ip] = append(d.hostsBy[ip], h)
				}
			}
		}
	}
	if d.current[feedPhish] {
		d.phish = s.feeds.Phishing(t.Domain)
	}
	if in.Ransomware {
		d.claims = s.ransomClaims(t)
	}
	return d
}

// applyThreats raises the threat findings.
func (s *Scanner) applyThreats(t *Target, d *threatData, raise raiseFn) {
	for _, ip := range sortedKeys(d.hostsBy) {
		hs := dedupe(d.hostsBy[ip])
		sort.Strings(hs)
		where := hs[0] + " (" + ip + ")"
		if len(hs) > 1 {
			where = fmt.Sprintf("%s and %d more point at %s, which", hs[0], len(hs)-1, ip)
		}
		if d.current[feedFeodo] {
			if e, ok := s.feeds.C2(ip); ok {
				what := "botnet"
				if e.Malware != "" {
					what = e.Malware + " botnet"
				}
				last := ""
				if e.LastOnline != "" {
					last = ", last seen online on " + e.LastOnline
				}
				raise("threat:feodo:"+ip, "listed-malicious", "high", hs[0], fmt.Sprintf("%s is listed by Feodo Tracker as a command-and-control server of the %s%s.", where, what, last), "Feodo Tracker (abuse.ch)")
			}
		}
		if d.current[feedC2Intel] {
			if what, ok := s.feeds.C2Intel(ip); ok {
				raise("threat:c2intel:"+ip, "listed-malicious", "high", hs[0], fmt.Sprintf("%s is listed by C2IntelFeeds as a %s control server, seen in the last 30 days.", where, what), "C2IntelFeeds")
			}
		}
		if a := d.asns[ip]; a != nil && d.current[feedASNDROP] {
			if e, ok := s.feeds.ASNDropped(a.ASN); ok {
				raise("threat:asndrop:"+ip, "listed-malicious", "high", hs[0], fmt.Sprintf("%s is announced by AS%d %s, a network operator on the Spamhaus ASN-DROP list: whole networks run for or by criminals.", where, a.ASN, e.Name), "The Spamhaus Project (ASN-DROP)")
			}
		}
		if d.current[dropFeedFor(ip)] {
			if n, ok := s.feeds.Drop(ip); ok {
				raise("threat:drop:"+ip, "listed-malicious", "high", hs[0], fmt.Sprintf("%s is in %s, a network on the Spamhaus DROP list (%s): networks taken over or run by criminals.", where, n.CIDR, n.SBL), "The Spamhaus Project (DROP)")
			}
		}
	}
	if d.current[feedDomains] {
		const list = "HaGeZi Threat Intelligence Feeds, a public list of domains used for malware, phishing and scams"
		told := map[string]bool{}
		for _, h := range d.names {
			if e, ok := s.feeds.BadDomain(h); ok && !told[e] {
				told[e] = true
				host := h
				if underDomain(e, t.Domain) {
					host = e
				}
				raise("threat:domain:"+e, "listed-malicious", "medium", host, fmt.Sprintf("%s is on %s. Networks that use the list block it for their users.", e, list), "HaGeZi TIF")
			}
			for _, c := range d.aliases[h] {
				if e, ok := s.feeds.BadDomain(c); ok && !underDomain(c, t.Domain) {
					raise("threat:alias:"+h, "listed-malicious", "high", h, fmt.Sprintf("%s is an alias (CNAME) for %s, and %s is on %s.", h, c, e, list), "HaGeZi TIF")
				}
			}
		}
	}
	for _, h := range sortedKeys(d.phish) {
		raise("threat:phish:"+h, "listed-malicious", "high", h, fmt.Sprintf("OpenPhish lists a phishing page on %s: %s", h, defang(d.phish[h])), "OpenPhish")
	}
	for _, c := range d.claims {
		sev, why := "high", "The post names "+t.Domain+" as the victim."
		switch c.How {
		case claimByMention:
			why = "The text of the post names your domain, so you may be the victim, or a customer or supplier of it."
		case claimByName:
			sev, why = "medium", "It matches by name only, so it may be another organisation with the same name."
		}
		raise("ransom:"+t.Domain+":"+c.key(), "ransomware-claim", sev, t.Domain, fmt.Sprintf("The ransomware group %q listed %q on its leak site on %s. %s "+
			"A claim is not proof: groups also post old, exaggerated or false claims.", c.Group, c.Victim, c.Date, why), "RansomLook")
	}
}

// defang writes an address so that no mail client or browser turns it into a link.
func defang(u string) string {
	return strings.Replace(strings.Replace(u, "http", "hxxp", 1), ".", "[.]", 1)
}

// reliableFor says whether an open threat finding this scan did not raise again can be closed.
func (d *threatData) reliableFor(kind, key string, dnsClean bool) bool {
	if d == nil || kind != "listed-malicious" {
		return false // a ransomware claim is closed by hand once it was looked into
	}
	p := strings.SplitN(key, ":", 3)
	if len(p) != 3 {
		return false
	}
	name := map[string]string{"feodo": feedFeodo, "drop": dropFeedFor(p[2]), "phish": feedPhish, "c2intel": feedC2Intel, "asndrop": feedASNDROP, "domain": feedDomains, "alias": feedDomains}[p[1]]
	switch {
	case !d.on[name]:
		return true // the list was switched off: nothing would ever check this again
	case name == feedPhish:
		return false // the feed holds only the newest pages, so dropping off it does not mean the page is gone
	case !d.current[name]:
		return false
	case name == feedDomains:
		return dnsClean // every name and alias was read and compared with a current list
	case name == feedASNDROP && len(d.hostsBy[p[2]]) > 0 && d.asns[p[2]] == nil:
		return false // who announces the address could not be read this time
	case len(d.hostsBy[p[2]]) > 0:
		return true // still in use here, and no longer on a current list
	}
	return dnsClean // no name points at the address any more
}

// ---------------------------------------------------------------- infostealers

// StealerReport is what Hudson Rock says about a domain: how many computers infected with
// password-stealing malware held logins for it. It holds counts and host names, never logins.
type StealerReport struct {
	Employees, Users, ThirdParties int
	LastEmployee, LastUser         string
	Families                       []string // most common first
	Sites                          []string // your own sign-in hosts found in the stolen data, most common first
}

// Infostealers asks Hudson Rock's free Cavalier service about a domain.
func (e *Enricher) Infostealers(ctx context.Context, root string) (*StealerReport, error) {
	var raw json.RawMessage
	if err := e.getJSON(ctx, e.urls.hudsonrock+"search-by-domain?domain="+url.QueryEscape(root), nil, &raw); err != nil {
		return nil, err
	}
	return parseStealers(raw, root)
}

func parseStealers(body []byte, root string) (*StealerReport, error) {
	var in struct {
		Employees    *flexInt           `json:"employees"`
		Users        *flexInt           `json:"users"`
		ThirdParties flexInt            `json:"third_parties"`
		LastEmployee string             `json:"last_employee_compromised"`
		LastUser     string             `json:"last_user_compromised"`
		Families     map[string]flexInt `json:"stealerFamilies"`
		Data         struct {
			Employees []struct {
				N   flexInt `json:"occurrence"`
				URL string  `json:"url"`
			} `json:"employees_urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("unreadable response")
	}
	if in.Employees == nil || in.Users == nil { // an error message, not an answer of zero
		return nil, errors.New("the answer has no counts")
	}
	r := &StealerReport{Employees: max(int(*in.Employees), 0), Users: max(int(*in.Users), 0), ThirdParties: max(int(in.ThirdParties), 0),
		LastEmployee: dayOf(in.LastEmployee), LastUser: dayOf(in.LastUser)}
	fams := map[string]int{}
	for f, n := range in.Families {
		if f = threatText(f, 30); f != "" && !strings.EqualFold(f, "total") && n > 0 {
			fams[f] = int(n)
		}
	}
	r.Families = topKeys(fams, 4)
	sites := map[string]int{}
	for _, u := range in.Data.Employees {
		p, err := url.Parse(strings.TrimSpace(u.URL))
		if err != nil {
			continue
		}
		if h := cleanHost(p.Hostname()); h != "" && underDomain(h, root) {
			sites[h] += max(int(u.N), 1)
		}
	}
	r.Sites = topKeys(sites, 5)
	return r, nil
}

// topKeys returns the n keys with the highest counts.
func topKeys(m map[string]int, n int) []string {
	k := sortedKeys(m)
	sort.SliceStable(k, func(i, j int) bool { return m[k[i]] > m[k[j]] })
	if len(k) > n {
		k = k[:n]
	}
	return k
}

// finding words and grades the report ("" severity = nothing to report).
func (r *StealerReport) finding(root string) (sev, detail string) {
	if r == nil || r.Employees == 0 && r.Users == 0 {
		return "", ""
	}
	last := func(d string) string {
		if d == "" {
			return ""
		}
		return " (the latest on " + d + ")"
	}
	sev = "medium"
	if r.Employees > 0 {
		sev = "high"
	}
	detail = fmt.Sprintf("Hudson Rock knows of %s with staff logins for %s%s and %s with logins of its customers or users%s, all infected with password-stealing malware.",
		countOf(r.Employees, "computer", "computers"), root, last(r.LastEmployee), countOf(r.Users, "computer", "computers"), last(r.LastUser))
	if len(r.Sites) > 0 {
		detail += " Your sign-in sites in the stolen staff logins: " + strings.Join(r.Sites, ", ") + "."
	}
	if len(r.Families) > 0 {
		detail += " Malware: " + strings.Join(r.Families, ", ") + "."
	}
	return sev, detail
}
