package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// More threat lists, handled like the ones in threat.go: downloaded, matched on this machine,
// nothing sent.
//
//   - HaGeZi Threat Intelligence Feeds (mini): domains used for malware, phishing and scams;
//   - Spamhaus DROP for IPv6, and ASN-DROP: whole networks (ASNs) run by criminals;
//   - C2IntelFeeds: Cobalt Strike control servers (non-commercial terms, so off by default);
//   - Metasploit's module list and the Nuclei templates' CVE list: which vulnerabilities
//     anyone can exploit, or test for, with a ready-made public tool.

const (
	feedDomains    = "feed-hagezi-tif"
	feedDROP6      = "feed-spamhaus-drop6"
	feedASNDROP    = "feed-spamhaus-asndrop"
	feedC2Intel    = "feed-c2intel"
	feedMetasploit = "feed-metasploit"
	feedNuclei     = "feed-nuclei"
)

// parseDomainList reads one domain per line ("#" starts a comment). A name that is itself a
// public suffix, such as a shared hosting domain, is dropped: it would condemn every customer.
func parseDomainList(body []byte) ([]string, error) {
	var out []string
	bad := 0
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		h := cleanHost(l)
		if _, ok := registrableOf(h); h == "" || !ok {
			bad++
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		out = append(out, h)
	}
	if len(out) < 1000 || bad > len(out)/10 {
		return nil, fmt.Errorf("the malicious-domain list has only %d usable names (%d other lines)", len(out), bad)
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// ASNDrop is one network operator on the Spamhaus ASN-DROP list.
type ASNDrop struct {
	ASN  int    `json:"a"`
	Name string `json:"n,omitempty"`
}

// parseASNDROP reads Spamhaus ASN-DROP: one JSON object per line, the last says how many there are.
func parseASNDROP(body []byte) ([]ASNDrop, error) {
	var out []ASNDrop
	records, seen := -1, 0
	for _, l := range strings.Split(string(body), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		var e struct {
			ASN     flexInt `json:"asn"`
			Name    string  `json:"asname"`
			Type    string  `json:"type"`
			Records *int    `json:"records"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			return nil, errors.New("the ASN-DROP list is not in the expected format")
		}
		if e.Type == "metadata" {
			if e.Records != nil {
				records = *e.Records
			}
			continue
		}
		seen++
		if e.ASN > 0 {
			out = append(out, ASNDrop{int(e.ASN), threatText(e.Name, 60)})
		}
	}
	if records < 0 || seen != records || len(out) < 20 {
		return nil, fmt.Errorf("the ASN-DROP list looks incomplete: %d networks, %d announced", len(out), records)
	}
	return out, nil
}

// parseC2Intel reads C2IntelFeeds' "ip,ioc" list.
func parseC2Intel(body []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		ip, what, _ := strings.Cut(l, ",")
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || a.Zone() != "" {
			continue
		}
		name := "command-and-control"
		if strings.Contains(strings.ToLower(what), "cobalt") {
			name = "Cobalt Strike"
		}
		out[a.Unmap().String()] = name
	}
	if len(out) < 10 {
		return nil, fmt.Errorf("the C2IntelFeeds list has only %d usable addresses", len(out))
	}
	return out, nil
}

// ExploitModule is the best Metasploit module for a CVE.
type ExploitModule struct {
	Path string `json:"p"`
	Rank int    `json:"r"` // Metasploit's own reliability rating, 0 to 600
}

// reliable is Metasploit's "Great" or "Excellent": it works without guesswork and rarely crashes the target.
func (m ExploitModule) reliable() bool { return m.Rank >= 500 }

// parseMetasploit reads Metasploit's module list and keeps, for each CVE, the highest-rated exploit
// that works over the network. Local privilege escalation does not concern the outside.
func parseMetasploit(body []byte) (map[string]ExploitModule, error) {
	var in map[string]struct {
		Path string   `json:"fullname"`
		Type string   `json:"type"`
		Rank int      `json:"rank"`
		Refs []string `json:"references"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("the Metasploit list is not in the expected format")
	}
	out := map[string]ExploitModule{}
	for _, k := range sortedKeys(in) {
		m := in[k]
		if m.Type != "exploit" || strings.Contains(m.Path, "/local/") {
			continue
		}
		for _, r := range m.Refs {
			if r = strings.ToUpper(r); !exactCVE.MatchString(r) {
				continue
			}
			if old, ok := out[r]; !ok || m.Rank > old.Rank {
				out[r] = ExploitModule{threatText(m.Path, 150), min(max(m.Rank, 0), 600)}
			}
		}
	}
	if len(out) < 100 {
		return nil, fmt.Errorf("the Metasploit list names only %d vulnerabilities", len(out))
	}
	return out, nil
}

// parseNuclei reads the Nuclei templates' CVE list: one JSON object per line.
func parseNuclei(body []byte) ([]string, error) {
	var out []string
	for _, l := range strings.Split(string(body), "\n") {
		var e struct {
			ID string `json:"ID"`
		}
		if l = strings.TrimSpace(l); l == "" || json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		if id := strings.ToUpper(e.ID); exactCVE.MatchString(id) {
			out = append(out, id)
		}
	}
	if len(out) < 100 {
		return nil, fmt.Errorf("the Nuclei list names only %d vulnerabilities", len(out))
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// ---------------------------------------------------------------- lookups (safe on nil and empty)

// BadDomain returns the entry of the malicious-domain list that covers host: the name itself or
// a parent of it, down to the registrable domain.
func (f *Feeds) BadDomain(host string) (string, bool) {
	host = cleanHost(host)
	reg, ok := registrableOf(host)
	if !ok || !f.threatFeedCurrent(feedDomains) {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for h := host; underDomain(h, reg); {
		if _, hit := slices.BinarySearch(f.domains, h); hit {
			return h, true
		}
		_, rest, more := strings.Cut(h, ".")
		if !more {
			break
		}
		h = rest
	}
	return "", false
}

// ASNDropped returns the ASN-DROP entry of a network.
func (f *Feeds) ASNDropped(asn int) (ASNDrop, bool) {
	if !f.threatFeedCurrent(feedASNDROP) {
		return ASNDrop{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.asnDrop[asn]
	return e, ok
}

// C2Intel returns the control-server software C2IntelFeeds saw on an address.
func (f *Feeds) C2Intel(ip string) (string, bool) {
	if !f.threatFeedCurrent(feedC2Intel) {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.c2intel[ip]
	return w, ok
}

// Exploit returns the Metasploit module for a CVE.
func (f *Feeds) Exploit(cve string) (ExploitModule, bool) {
	if f == nil {
		return ExploitModule{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.metasploit[strings.ToUpper(cve)]
	return m, ok
}

// PublicCheck reports whether Nuclei has a ready-made check for a CVE.
func (f *Feeds) PublicCheck(cve string) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := slices.BinarySearch(f.nuclei, strings.ToUpper(cve))
	return ok
}

// scriptAttackDomains served altered scripts to sites that trusted them (the 2024 polyfill.io
// attack and the other script hosts of the same operator, as published by Sansec). They are
// checked without any list.
var scriptAttackDomains = map[string]bool{"polyfill.io": true, "bootcdn.net": true, "bootcss.com": true, "staticfile.net": true, "staticfile.org": true,
	"unionadjs.com": true, "xhsbpza.com": true, "macoms.la": true, "newcrbpc.com": true}

// badScriptHost says why a script host is dangerous ("" = it is not known to be).
func (s *Scanner) badScriptHost(host string) string {
	if reg, ok := registrableOf(host); ok && scriptAttackDomains[reg] {
		return reg + " was used in the polyfill.io attack, which altered scripts to attack the visitors of the sites that load them"
	}
	if s.cfg.Intel.Domains {
		if d, ok := s.feeds.BadDomain(host); ok {
			return d + " is on a public list of domains used for malware, phishing and scams (HaGeZi Threat Intelligence Feeds)"
		}
	}
	return ""
}
