package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The Threat intelligence page, its API and its assistant tools: look an indicator up in the
// downloaded lists and in your own inventory, and see what is happening outside (newly
// exploited vulnerabilities, ransomware claims). Everything is answered from this machine:
// looking something up sends it to nobody.

// threatKinds are the finding kinds shown on the Threat intelligence page.
var threatKinds = map[string]bool{"listed-malicious": true, "ransomware-claim": true, "infostealer-exposure": true, "ip-flagged": true, "tor-exit": true, "malicious-script": true, "route-invalid": true,
	"leaked-credentials": true, "repo-exposure": true, "lookalike-domain": true, "phishing-clone": true, "lookalike-tls-issued": true}

const (
	threatRecentDays = 30
	threatPageRows   = 25
)

// Indicator is something to look up.
type Indicator struct{ Type, Value string } // Type: ip, domain, cve or name

var exactCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// refanger undoes the usual ways of writing an address so that it is not clickable.
var refanger = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "[:]", ":", "[://]", "://", "[at]", "@")

// parseIndicator recognises an address, a domain, a web address (its host is looked up), a
// CVE number or, failing those, the name of an organisation or ransomware group.
func parseIndicator(q string) (Indicator, bool) {
	q = refanger.Replace(threatText(q, 300))
	low := strings.ToLower(q)
	if up := strings.ToUpper(q); exactCVE.MatchString(up) {
		return Indicator{"cve", up}, true
	}
	host := low
	if strings.HasPrefix(low, "hxxp") {
		low = "http" + low[4:]
	}
	if strings.Contains(low, "://") {
		u, err := url.Parse(low)
		if err != nil {
			return Indicator{}, false
		}
		host = u.Hostname()
		if host == "" {
			return Indicator{}, false
		}
	} else if ap, err := netip.ParseAddrPort(low); err == nil {
		host = ap.Addr().String()
	} else if i := strings.IndexByte(low, '/'); i > 0 && cleanHost(low[:i]) != "" {
		host = low[:i] // example.com/path
	}
	if h := cleanHost(host); h != "" {
		if _, err := netip.ParseAddr(h); err == nil {
			return Indicator{"ip", h}, true
		}
		return Indicator{"domain", h}, true
	}
	if strings.Contains(low, "://") || len([]rune(q)) < 3 {
		return Indicator{}, false
	}
	return Indicator{"name", clip(q, searchMaxLen)}, true
}

// ThreatHit is one thing a list says about an indicator.
type ThreatHit struct {
	List   string `json:"list"`
	Bad    bool   `json:"malicious"` // false: context, such as the cloud provider
	Detail string `json:"detail"`
}

// ThreatAnswer is the result of a lookup.
type ThreatAnswer struct {
	Indicator  string         `json:"indicator"`
	Type       string         `json:"type"`
	Listed     bool           `json:"listed"`
	Hits       []ThreatHit    `json:"hits"`
	NotChecked []string       `json:"not_checked"` // lists that apply but are off or not downloaded yet
	Findings   []Finding      `json:"-"`
	Assets     []Asset        `json:"-"`
	Links      []EvidenceLink `json:"-"`
}

// threatLists describes the lists, with the kinds of indicator each one answers for.
var threatLists = map[string]struct{ Label, What, For string }{
	feedFeodo:      {"Feodo Tracker", "Botnet control servers", "ip"},
	feedDROP:       {"Spamhaus DROP", "Criminal networks", "ip"},
	feedDROP6:      {"Spamhaus DROP (IPv6)", "Criminal IPv6 networks", "ip"},
	feedASNDROP:    {"Spamhaus ASN-DROP", "Criminal network operators", ""},
	feedDomains:    {"HaGeZi TIF", "Malware, phishing and scam domains", "domain"},
	feedC2Intel:    {"C2IntelFeeds", "Cobalt Strike control servers", "ip"},
	feedMetasploit: {"Metasploit", "Vulnerabilities with a ready-made exploit", "cve"},
	feedNuclei:     {"Nuclei", "Vulnerabilities public scanners test for", "cve"},
	feedIPsum:      {"IPsum", "Addresses on three or more blacklists", "ip"},
	feedTor:        {"Tor exit list", "Tor exit nodes", "ip"},
	feedPhish:      {"OpenPhish", "Phishing pages", "domain ip"},
	feedRansom:     {"RansomLook", "Ransomware claims, last 90 days", "domain name"},
	feedKEV:        {"CISA KEV", "Vulnerabilities exploited in the wild", "cve"},
}

// hasMention reports whether text names value as a whole: 1.2.3.4 is not in 11.2.3.45, and
// example.com is in www.example.com but not in badexample.com. Both are lower case.
func hasMention(text, value string) bool {
	word := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' }
	isIP := net4or6(value)
	for from := 0; ; {
		i := strings.Index(text[from:], value)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(value)
		inside := i > 0 && (word(text[i-1]) || isIP && (text[i-1] == '.' || text[i-1] == ':')) // the middle of a longer name or address
		goesOn := end < len(text) && (word(text[end]) || text[end] == '.' && end+1 < len(text) && word(text[end+1]))
		if !inside && !goesOn {
			return true
		}
		from = i + 1
	}
}

func net4or6(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// lookupThreat answers for one indicator from the lists and the inventory.
func (s *Server) lookupThreat(ind Indicator) (*ThreatAnswer, error) {
	f := s.eng.feeds
	f.LoadStored(append([]string{}, threatFeeds...)...)
	f.LoadStored(cloudFeeds...)
	a := &ThreatAnswer{Indicator: ind.Value, Type: ind.Type, Hits: []ThreatHit{}, NotChecked: []string{}}
	hit := func(list, detail string, bad bool) {
		a.Hits = append(a.Hits, ThreatHit{list, bad, detail})
		a.Listed = a.Listed || bad
	}
	for _, n := range threatFeeds {
		if l := threatLists[n]; containsStr(strings.Fields(l.For), ind.Type) && !f.usable(n) {
			a.NotChecked = append(a.NotChecked, l.Label)
		}
	}
	switch ind.Type {
	case "ip":
		if e, ok := f.C2(ind.Value); ok {
			d := "Botnet control server"
			if e.Malware != "" {
				d += " (" + e.Malware + ")"
			}
			if e.LastOnline != "" {
				d += ", last seen online on " + e.LastOnline
			}
			hit("Feodo Tracker", d, true)
		}
		if n, ok := f.Drop(ind.Value); ok {
			hit("Spamhaus DROP", "In "+n.CIDR+", a network taken over or run by criminals ("+n.SBL+")", true)
		}
		if w, ok := f.C2Intel(ind.Value); ok {
			hit("C2IntelFeeds", w+" control server, seen in the last 30 days", true)
		}
		if f.Blacklisted(ind.Value) {
			hit("IPsum", "On three or more public blacklists. These also catch harmless internet scanners", true)
		}
		if f.usable(feedTor) && f.TorExit(ind.Value) {
			hit("Tor exit list", "A Tor exit node: anyone's traffic can come from here", false)
		}
		if c, ok := f.Cloud(ind.Value); ok {
			hit("Cloud ranges", "Belongs to "+cloudLabel(c), false)
		}
		for h, u := range f.Phishing(ind.Value) {
			hit("OpenPhish", "Phishing page on "+h+": "+defang(u), true)
		}
	case "domain":
		if e, ok := f.BadDomain(ind.Value); ok {
			hit("HaGeZi TIF", e+" is listed as used for malware, phishing or scams", true)
		}
		ph := f.Phishing(ind.Value)
		for i, h := range sortedKeys(ph) {
			if i == 10 {
				hit("OpenPhish", "More pages are listed", true)
				break
			}
			hit("OpenPhish", "Phishing page on "+h+": "+defang(ph[h]), true)
		}
		reg, ok := registrableOf(ind.Value)
		for _, c := range f.Claims(ransomWindowDays) {
			if ok && (containsStr(c.Domains, reg) || containsStr(c.Mention, reg)) {
				hit("RansomLook", c.describe(), false)
			}
		}
	case "name":
		n, want := 0, strings.ToLower(ind.Value)
		for _, c := range f.Claims(ransomWindowDays) {
			if strings.Contains(strings.ToLower(c.Victim+" "+strings.Join(c.Domains, " ")), want) || strings.EqualFold(c.Group, ind.Value) {
				if n++; n > threatPageRows {
					hit("RansomLook", "More posts match. Use a longer name to narrow it down", false)
					break
				}
				hit("RansomLook", c.describe(), false)
			}
		}
	case "cve":
		if e, ok := f.KEV(ind.Value); ok {
			d := e.Name + ". Exploited in the wild, in the catalogue since " + e.Added
			if e.Ransomware {
				d += ", used by ransomware"
			}
			hit("CISA KEV", d, true)
		}
		if m, ok := f.Exploit(ind.Value); ok {
			hit("Metasploit", "Anyone can exploit it with a ready-made module: "+m.Path, true)
		}
		if f.PublicCheck(ind.Value) {
			hit("Nuclei", "Public scanners test for it", false)
		}
		if p, ok := epssCached(ind.Value); ok {
			hit("FIRST EPSS", fmt.Sprintf("A %.0f%% chance of exploitation in the next 30 days", p*100), false)
		}
	}
	a.Links = indicatorLinks(ind)
	if ind.Type == "name" {
		return a, nil
	}
	want := strings.ToLower(ind.Value)
	assets, _, err := s.store.ListAssets("", "", want)
	if err != nil {
		return nil, err
	}
	for _, x := range assets {
		if len(a.Assets) < threatPageRows && hasMention(strings.ToLower(x.Value+" "+x.Details), want) {
			a.Assets = append(a.Assets, x)
		}
	}
	fs, err := s.store.ListFindings("", "")
	if err != nil {
		return nil, err
	}
	for _, x := range fs {
		if x.Status != "resolved" && len(a.Findings) < threatPageRows && hasMention(strings.ToLower(x.Host+" "+x.Key+" "+x.Detail), want) {
			a.Findings = append(a.Findings, x)
		}
	}
	return a, nil
}

func (c RansomClaim) describe() string {
	return c.Date + ": " + c.Group + " listed \"" + c.Victim + "\" on its leak site (a claim, not proof)"
}

// usable reports whether a list is loaded and recent enough to answer from.
func (f *Feeds) usable(name string) bool {
	switch name {
	case feedKEV, feedRansom, feedMetasploit, feedNuclei:
		return !f.Loaded(name).IsZero()
	}
	return f.threatFeedCurrent(name)
}

// entries counts what a list holds.
func (f *Feeds) entries(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch name {
	case feedFeodo:
		return len(f.feodo)
	case feedDROP:
		return len(f.drop)
	case feedDROP6:
		return len(f.drop6)
	case feedASNDROP:
		return len(f.asnDrop)
	case feedDomains:
		return len(f.domains)
	case feedC2Intel:
		return len(f.c2intel)
	case feedMetasploit:
		return len(f.metasploit)
	case feedNuclei:
		return len(f.nuclei)
	case feedIPsum:
		return len(f.ipsum)
	case feedPhish:
		return len(f.phish)
	case feedRansom:
		return len(f.claims)
	case feedKEV:
		return len(f.kev)
	case feedTor:
		return len(f.tor)
	}
	return 0
}

// indicatorLinks are places to read more. The person's browser opens them, never the agent.
func indicatorLinks(ind Indicator) []EvidenceLink {
	p, q := url.PathEscape(ind.Value), url.QueryEscape(ind.Value)
	switch ind.Type {
	case "ip":
		return []EvidenceLink{{"VirusTotal", "https://www.virustotal.com/gui/ip-address/" + p, "what security products say"},
			{"AbuseIPDB", "https://www.abuseipdb.com/check/" + p, "abuse reports from other people"},
			{"Shodan", "https://www.shodan.io/host/" + p, "open ports and software"}}
	case "domain":
		return []EvidenceLink{{"VirusTotal", "https://www.virustotal.com/gui/domain/" + p, "what security products say"},
			{"urlscan.io", "https://urlscan.io/search/#domain:" + q, "what the site showed when others scanned it"},
			{"RDAP registration record", "https://rdap.org/domain/" + p, "registrar, dates and status"}}
	case "cve":
		return []EvidenceLink{{"NVD", "https://nvd.nist.gov/vuln/detail/" + p, "the vulnerability record"},
			{"CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + q, "whether and since when it is exploited"}}
	}
	return []EvidenceLink{{"RansomLook", "https://www.ransomlook.io/recent", "recent posts on ransomware leak sites"}}
}

// ---------------------------------------------------------------- overview

// KEVRow is one exploited vulnerability, with where it may affect you.
type KEVRow struct {
	CVE        string   `json:"cve"`
	Name       string   `json:"name"`
	Added      string   `json:"added"`
	Ransomware bool     `json:"ransomware"`
	Domains    []string `json:"your_domains"` // monitored domains with an address it may affect
}

// ThreatList is the state of one list.
type ThreatList struct {
	Name    string `json:"name"`
	What    string `json:"what"`
	Enabled bool   `json:"enabled"`
	Fetched string `json:"fetched,omitempty"`
	Usable  bool   `json:"usable"`
	Entries int    `json:"entries"`
}

// GroupCount is how many claims a ransomware group made.
type GroupCount struct {
	Group string `json:"group"`
	N     int    `json:"claims"`
}

// ThreatOverview is the Threat intelligence page.
type ThreatOverview struct {
	Findings   []Finding     // open, worst first
	Yours      []KEVRow      // exploited vulnerabilities that may affect your addresses
	NewKEV     []KEVRow      // added to the catalogue in the last 30 days
	NewKEVAll  int           //   and how many there are in all
	Claims     []RansomClaim // the newest
	ClaimsAll  int           // in the last 30 days
	Groups     []GroupCount  // the most active in the last 30 days
	Lists      []ThreatList
	NothingYet bool // no list was ever downloaded
}

func (s *Server) threatOverview() (*ThreatOverview, error) {
	st, err := s.store.LoadSettings()
	if err != nil {
		return nil, err
	}
	f := s.eng.feeds
	f.LoadStored(threatFeeds...)
	on := map[string]bool{feedFeodo: st.FeodoEnabled, feedDROP: st.DROPEnabled, feedIPsum: st.IPsumEnabled, feedPhish: st.OpenPhishEnabled,
		feedDROP6: st.DROPEnabled, feedASNDROP: st.DROPEnabled, feedDomains: st.BadDomainsEnabled, feedC2Intel: st.C2IntelEnabled,
		feedMetasploit: st.ExploitsEnabled, feedNuclei: st.ExploitsEnabled, feedRansom: st.RansomwareEnabled, feedKEV: st.KEVEnabled, feedTor: st.TorExitEnabled}
	o := &ThreatOverview{NothingYet: true}
	for _, n := range threatFeeds {
		l := ThreatList{Name: threatLists[n].Label, What: threatLists[n].What, Enabled: on[n], Usable: f.usable(n), Entries: f.entries(n)}
		if at := f.Loaded(n); !at.IsZero() {
			l.Fetched, o.NothingYet = at.UTC().Format(time.RFC3339), false
		}
		o.Lists = append(o.Lists, l)
	}

	fs, err := s.store.ListFindings("", "open")
	if err != nil {
		return nil, err
	}
	for _, x := range fs {
		if threatKinds[x.Kind] {
			o.Findings = append(o.Findings, x)
		}
	}
	sort.SliceStable(o.Findings, func(i, j int) bool { return sevRank(o.Findings[i].Severity) > sevRank(o.Findings[j].Severity) })

	vulns, _, err := s.store.ListAssets("", "vulnerability", "")
	if err != nil {
		return nil, err
	}
	yours := map[string][]string{}
	for _, v := range vulns {
		yours[v.Value] = append(yours[v.Value], v.Root)
	}
	since := time.Now().UTC().AddDate(0, 0, -threatRecentDays).Format("2006-01-02")
	f.mu.Lock()
	for cve, e := range f.kev {
		row := KEVRow{CVE: cve, Name: e.Name, Added: e.Added, Ransomware: e.Ransomware, Domains: dedupe(yours[cve])}
		if len(row.Domains) > 0 {
			sort.Strings(row.Domains)
			o.Yours = append(o.Yours, row)
		}
		if e.Added >= since {
			o.NewKEV = append(o.NewKEV, row)
		}
	}
	f.mu.Unlock()
	for _, l := range [][]KEVRow{o.Yours, o.NewKEV} {
		sort.Slice(l, func(i, j int) bool {
			if l[i].Added != l[j].Added {
				return l[i].Added > l[j].Added
			}
			return l[i].CVE < l[j].CVE
		})
	}
	o.NewKEVAll = len(o.NewKEV)
	if len(o.NewKEV) > threatPageRows {
		o.NewKEV = o.NewKEV[:threatPageRows]
	}

	o.Claims = f.Claims(threatRecentDays)
	o.ClaimsAll = len(o.Claims)
	by := map[string]int{}
	for _, c := range o.Claims {
		by[c.Group]++
	}
	for _, g := range topKeys(by, 8) {
		o.Groups = append(o.Groups, GroupCount{g, by[g]})
	}
	if len(o.Claims) > threatPageRows {
		o.Claims = o.Claims[:threatPageRows]
	}
	return o, nil
}

// threats is the Threat intelligence page.
func (s *Server) threats(w http.ResponseWriter, r *http.Request, sess *Session) {
	o, err := s.threatOverview()
	if err != nil {
		s.serverError(w, r, sess, err)
		return
	}
	data := map[string]any{"Title": "Threat intelligence", "Nav": "threats", "O": o, "Days": threatRecentDays}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		data["Q"] = clip(q, 300)
		if ind, ok := parseIndicator(q); !ok {
			data["BadQ"] = true
		} else if data["A"], err = s.lookupThreat(ind); err != nil {
			s.serverError(w, r, sess, err)
			return
		}
	}
	s.render(w, r, sess, "threats", http.StatusOK, data)
}

// ---------------------------------------------------------------- API and assistants

func (a *ThreatAnswer) forAPI() map[string]any {
	return map[string]any{"indicator": a.Indicator, "type": a.Type, "listed": a.Listed, "hits": a.Hits, "not_checked": a.NotChecked,
		"findings": apiFindings(a.Findings), "assets": mcpAssets(a.Assets)}
}

func (o *ThreatOverview) forAPI() map[string]any {
	none := func(l []KEVRow) []KEVRow { return append([]KEVRow{}, l...) }
	return map[string]any{"findings": apiFindings(o.Findings), "exploited_on_your_assets": none(o.Yours), "newly_exploited": none(o.NewKEV),
		"newly_exploited_total": o.NewKEVAll, "ransomware_claims": append([]RansomClaim{}, o.Claims...), "ransomware_claims_total": o.ClaimsAll,
		"ransomware_groups": append([]GroupCount{}, o.Groups...), "days": threatRecentDays, "lists": o.Lists,
		"credits": "Ransomware claims: RansomLook (CC BY 4.0). Networks: The Spamhaus Project. Control servers: abuse.ch."}
}

func (s *Server) apiThreats(w http.ResponseWriter, _ *http.Request, _ *apiWho) {
	o, err := s.threatOverview()
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not read threat intelligence")
		return
	}
	apiJSON(w, o.forAPI())
}

func (s *Server) apiThreatLookup(w http.ResponseWriter, r *http.Request, _ *apiWho) {
	ind, ok := parseIndicator(r.URL.Query().Get("indicator"))
	if !ok {
		apiError(w, http.StatusBadRequest, "indicator must be an IP address, a domain, a web address, a CVE number or a name of at least 3 characters")
		return
	}
	a, err := s.lookupThreat(ind)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not look that up")
		return
	}
	apiJSON(w, a.forAPI())
}
