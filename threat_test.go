package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// threatFixtures are small, plausible copies of each threat list. 203.0.113.0/24 is the
// tests' own network: .11 is a botnet server, .12 is in a DROP network, .10 is blacklisted.
func threatFixtures() map[string][]byte {
	var ipsum, drop, phish strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&ipsum, "198.18.%d.%d\n", i/250, i%250)
	}
	ipsum.WriteString("203.0.113.10\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&drop, `{"cidr":"198.19.%d.0/24","sblid":"SBL%d","rir":"ripencc"}`+"\n", i, 1000+i)
	}
	drop.WriteString(`{"cidr":"203.0.113.12/32","sblid":"SBL777","rir":"arin"}` + "\n")
	drop.WriteString(`{"type":"metadata","timestamp":1766620800,"size":4000,"records":61,"copyright":"(c) 2026 The Spamhaus Project SLU"}` + "\n")
	for i := 0; i < 15; i++ {
		fmt.Fprintf(&phish, "https://bad%d.example.net/login\n", i)
	}
	phish.WriteString("https://blog.example.test/wp-content/verify.php?victim=jo@example.org\n")
	var domains, c2, nuclei strings.Builder
	domains.WriteString("# Title: test list\n")
	for i := 0; i < 1100; i++ {
		fmt.Fprintf(&domains, "bad%d.example.net\nworse%d.example\n", i, i)
	}
	domains.WriteString("evil-cdn.example\ngithub.io\nold.example.test\n") // github.io is shared hosting: never a match
	c2.WriteString("#ip,ioc\n")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&c2, "198.18.200.%d,Possible Cobaltstrike C2 IP\n", i)
	}
	c2.WriteString("203.0.113.13,Possible Cobaltstrike C2 IP\n")
	drop6, asn := `{"cidr":"2001:db8:bad::/48","sblid":"SBL666","rir":"ripencc"}`+"\n", `{"asn":64666,"rir":"ripencc","domain":"bad.example","cc":"XX","asname":"BADNET"}`+"\n"
	for i := 0; i < 30; i++ {
		drop6 += fmt.Sprintf(`{"cidr":"2001:db8:%x::/48","sblid":"SBL%d","rir":"ripencc"}`+"\n", 0x100+i, i)
		asn += fmt.Sprintf(`{"asn":%d,"rir":"arin","domain":"x.example","cc":"XX","asname":"N%d"}`+"\n", 64700+i, i)
	}
	meta := `{"type":"metadata","timestamp":1766620800,"size":4000,"records":31,"copyright":"(c) 2026 The Spamhaus Project SLU"}` + "\n"
	msf := `{"exploit_multi/http/apache_normalize_path_rce":{"fullname":"exploit/multi/http/apache_normalize_path_rce","type":"exploit","rank":600,"references":["CVE-2021-41773","URL-https://x.example"]},
		"exploit_linux/local/x":{"fullname":"exploit/linux/local/x","type":"exploit","rank":600,"references":["CVE-2016-5195"]},
		"auxiliary_scanner/x":{"fullname":"auxiliary/scanner/x","type":"auxiliary","rank":300,"references":["CVE-2014-0160"]}`
	for i := 0; i < 120; i++ {
		msf += fmt.Sprintf(`,"exploit_x%d":{"fullname":"exploit/x%d","type":"exploit","rank":300,"references":["CVE-2010-%d"]}`, i, i, 1000+i)
		fmt.Fprintf(&nuclei, `{"ID":"CVE-2011-%d","Info":{"Name":"x"},"file_path":"x.yaml"}`+"\n", 1000+i)
	}
	nuclei.WriteString(`{"ID":"CVE-2021-41773","Info":{"Name":"x"},"file_path":"x.yaml"}` + "\n")
	retire := `{"retire-example":{"vulnerabilities":[{"below":"9"}],"extractors":{"filename":["x-(§§version§§)\\\\.js"]}},
		"vue":{"vulnerabilities":[{"atOrAbove":"2.0.0-alpha.1","below":"3.0.0","severity":"low","identifiers":{"CVE":["CVE-2024-9506"],"summary":"ReDoS"}},{"below":"2.5.17","severity":"high","identifiers":{"summary":"XSS.","githubID":"GHSA-x"}}],
			"extractors":{"filecontent":["/\\*!\\n \\* Vue.js v(§§version§§)","(a)\\1(§§version§§)"],"func":["Vue.version"]}},
		"jquery":{"vulnerabilities":[{"below":"3.5.0","severity":"medium","identifiers":{"CVE":["CVE-2020-11022"],"summary":"XSS"}}],"extractors":{"filename":["jquery-(§§version§§)(\\.min)?\\.js"]}},
		"old":{"vulnerabilities":[{"below":"3.999.999","severity":"low","identifiers":{"summary":"unmaintained"}}],"extractors":{"filename":["old-(§§version§§)\\.js"]}}`
	for i := 0; i < 25; i++ {
		retire += fmt.Sprintf(`,"lib%d":{"vulnerabilities":[{"below":"1.0","severity":"low","identifiers":{"summary":"x"}}],"extractors":{"filename":["lib%d-(§§version§§)\\.js"]}}`, i, i)
	}
	return map[string][]byte{feedDomains: []byte(domains.String()), feedC2Intel: []byte(c2.String()), feedDROP6: []byte(drop6 + meta), feedASNDROP: []byte(asn + meta),
		feedMetasploit: []byte(msf + "}"), feedNuclei: []byte(nuclei.String()), feedRetire: []byte(retire + "}"), feedIPsum: []byte(ipsum.String()), feedDROP: []byte(drop.String()), feedPhish: []byte(phish.String()),
		feedFeodo: []byte(`[{"ip_address":"203.0.113.11","port":443,"status":"online","hostname":null,"as_number":64500,"as_name":"X","country":"GB","first_seen":"2026-11-01 10:00:00","last_online":"2026-12-24","malware":"Emotet"}]`),
		feedRansom: ransomFixture(
			ransomPost{"www.Example.test", "akira", "All their files"},
			ransomPost{"Initech Corp.", "qilin", "We took 200 GB from this company."},
			ransomPost{"Some Supplier Ltd", "play", "Customers include example.test and others"})}
}

type ransomPost struct{ title, group, desc string }

func ransomFixture(posts ...ransomPost) []byte {
	day := time.Now().UTC().AddDate(0, 0, -2).Format("2006-01-02")
	var l []map[string]any
	for i := 0; i < 30; i++ {
		posts = append(posts, ransomPost{fmt.Sprintf("Unrelated Firm %d", i), "lockbit", ""})
	}
	for _, p := range posts {
		l = append(l, map[string]any{"post_title": p.title, "group_name": p.group, "discovered": day + " 10:11:12.345678", "description": p.desc, "link": nil, "magnet": nil, "screen": nil})
	}
	b, _ := json.Marshal(l)
	return b
}

func TestThreatListParsers(t *testing.T) {
	fx := threatFixtures()
	if l, err := parseIPsum(fx[feedIPsum]); err != nil || len(l) != 601 {
		t.Errorf("IPsum: %d %v", len(l), err)
	}
	if l, err := parseDROP(fx[feedDROP]); err != nil || len(l) != 61 || l[60].SBL != "SBL777" {
		t.Errorf("DROP: %d %v", len(l), err)
	}
	// Cut short: the count in the last line is missing or does not add up.
	lines := strings.SplitAfter(string(fx[feedDROP]), "\n")
	for name, body := range map[string]string{"no last line": strings.Join(lines[:60], ""), "a line missing": strings.Join(lines[1:], "")} {
		if _, err := parseDROP([]byte(body)); err == nil {
			t.Errorf("DROP with %s was accepted", name)
		}
	}
	// One absurdly wide network must not flag half the internet.
	wide := strings.Replace(string(fx[feedDROP]), "198.19.0.0/24", "0.0.0.0/1", 1)
	if l, err := parseDROP([]byte(wide)); err != nil || len(l) != 60 {
		t.Errorf("wide network kept: %d %v", len(l), err)
	}
	if l, err := parseFeodo([]byte(`[]`)); err != nil || len(l) != 0 {
		t.Errorf("an empty Feodo list is normal after a takedown: %v", err)
	}
	m, err := parsePhish(fx[feedPhish])
	if err != nil || m["blog.example.test"] != "https://blog.example.test/wp-content/verify.php" {
		t.Errorf("phishing list must drop the query, which can name a victim: %q %v", m["blog.example.test"], err)
	}
	cl, err := parseRansomLook(fx[feedRansom])
	if err != nil || len(cl) != 33 || cl[0].Domains[0] != "example.test" || cl[2].Mention[0] != "example.test" {
		t.Errorf("RansomLook: %d %+v %v", len(cl), cl[:3], err)
	}
	page := []byte("<html><body>Service unavailable</body></html>")
	for name, parse := range map[string]func([]byte) error{
		"ipsum": func(b []byte) error { _, e := parseIPsum(b); return e }, "drop": func(b []byte) error { _, e := parseDROP(b); return e },
		"feodo": func(b []byte) error { _, e := parseFeodo(b); return e }, "phish": func(b []byte) error { _, e := parsePhish(b); return e },
		"ransom": func(b []byte) error { _, e := parseRansomLook(b); return e }} {
		for _, b := range [][]byte{page, nil, []byte("null"), []byte("{}")} {
			if parse(b) == nil {
				t.Errorf("%s accepted %q", name, b)
			}
		}
	}
	if got := threatText("Acme\u202e\x00\n  Ltd\u200b", 50); got != "Acme Ltd" {
		t.Errorf("control characters kept: %q", got)
	}
}

func TestMatchClaim(t *testing.T) {
	words := []string{"acme"}
	for _, c := range []struct{ victim, desc, want string }{
		{"acme.com", "", claimByDomain},
		{"https://www.acme.com/", "", claimByDomain},
		{"Acme", "", claimByName},
		{"ACME, Inc.", "", claimByName},
		{"Acme Holdings S.A.", "", claimByName},
		{"acme.fr", "", claimByName},
		{"Acme Dental Clinic", "", ""},
		{"Acmeology", "", ""},
		{"notacme.com", "", ""},
		{"Globex", "write to info@acme.com for proof", claimByMention},
		{"Globex", "acme.com.evil.org", ""},
		{"a**e.com", "", ""},
	} {
		body := ransomFixture(ransomPost{c.victim, "g", c.desc})
		cl, err := parseRansomLook(body)
		if err != nil {
			t.Fatal(err)
		}
		if got := matchClaim(cl[0], "acme.com", words); got != c.want {
			t.Errorf("%q / %q: %q, want %q", c.victim, c.desc, got, c.want)
		}
	}
}

func threatLab(t *testing.T) (*harness, *feedServer) {
	h := newHarness(t)
	fs := newFeedServer(t)
	h.eng.feeds.urls = fs.urls()
	st, _ := h.store.LoadSettings()
	st.FeodoEnabled, st.DROPEnabled, st.IPsumEnabled, st.RansomwareEnabled, st.OpenPhishEnabled, st.HudsonRockEnabled = true, true, true, true, true, true
	h.saveSettings(st)
	h.dns.add(t, "example.test. 60 IN A 203.0.113.10")
	h.dns.add(t, "bot.example.test. 60 IN A 203.0.113.11")
	h.dns.add(t, "drop.example.test. 60 IN A 203.0.113.12")
	for _, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		h.dns.addIP(t, ip, 64500, "203.0.113.0/24", "EXAMPLE")
	}
	h.src.addCert("bot.example.test", "drop.example.test")
	h.intel.hudson["example.test"] = `{"total":9,"totalStealers":31000000,"employees":2,"users":7,"third_parties":1,"last_employee_compromised":"2026-11-30T10:00:00.000Z",
		"last_user_compromised":null,"stealerFamilies":{"total":9,"RedLine":6,"Lumma":3},"data":{"employees_urls":[
		{"occurrence":5,"type":"employee","url":"https://vpn.example.test/login?token=SECRETTOKEN"},{"occurrence":1,"type":"employee","url":"https://mail.example.test/"},
		{"occurrence":9,"type":"employee","url":"https://elsewhere.test/"}]}}`
	return h, fs
}

func TestThreatFindings(t *testing.T) {
	h, fs := threatLab(t)
	h.intel.idb["203.0.113.10"] = idbBody("203.0.113.10", []int{443}, nil, []string{"compromised"})
	tg := h.addTarget("example.test", "")
	if tg = h.scan(tg.ID); tg.LastStatus != "ok" {
		t.Fatalf("scan: %s %s", tg.LastStatus, tg.LastError)
	}
	open := h.findingsOf("open")
	want := map[string][]string{
		"threat:feodo:203.0.113.11":                  {"listed-malicious", "high", "bot.example.test", "Emotet botnet"},
		"threat:drop:203.0.113.12":                   {"listed-malicious", "high", "drop.example.test", "SBL777"},
		"threat:phish:blog.example.test":             {"listed-malicious", "high", "blog.example.test", "hxxps://blog[.]example.test/wp-content/verify.php"},
		"ransom:example.test:akira:www.example.test": {"ransomware-claim", "high", "example.test", "names example.test as the victim"},
		"ransom:example.test:play:some supplier ltd": {"ransomware-claim", "high", "example.test", "The text of the post names your domain"},
		"stealer:example.test":                       {"infostealer-exposure", "high", "example.test", "vpn.example.test, mail.example.test"},
		"flag:203.0.113.10":                          {"ip-flagged", "high", "example.test", "three or more public blacklists"},
	}
	for k, w := range want {
		f, ok := open[k]
		if !ok || f.Kind != w[0] || f.Severity != w[1] || f.Host != w[2] || !strings.Contains(f.Detail, w[3]) {
			t.Errorf("%s: %+v", k, f)
		}
	}
	if open["flag:203.0.113.10"].Trust != trustTrusted {
		t.Error("Shodan's tag and IPsum are independent, so the flag must be trusted")
	}
	for k, f := range open {
		if strings.Contains(f.Detail, "SECRETTOKEN") || strings.Contains(f.Detail, "elsewhere") || strings.Contains(f.Detail, "jo@") {
			t.Errorf("%s leaks data from the source: %s", k, f.Detail)
		}
		if strings.Contains(k, "initech") || strings.Contains(k, "unrelated") {
			t.Errorf("claim about someone else raised: %s", k)
		}
	}

	// A list that cannot be downloaded any more, or is too old, closes nothing.
	stale := func(name string) {
		h.eng.feeds.mu.Lock()
		h.eng.feeds.loaded[name] = time.Now().Add(-threatListMaxAge - time.Hour)
		h.eng.feeds.mu.Unlock()
	}
	stale(feedFeodo)
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	h.intel.mu.Lock()
	h.intel.hudson = map[string]string{}
	h.intel.mu.Unlock()
	h.scan(tg.ID)
	open = h.findingsOf("open")
	for k := range want {
		if _, ok := open[k]; !ok {
			t.Errorf("%s was closed although its source was down", k)
		}
	}

	// A current list without the address closes it; a claim and a phishing page stay.
	fs.mu.Lock()
	fs.fail = false
	fs.body[feedFeodo] = []byte(`[]`)
	fs.mu.Unlock()
	stale(feedFeodo)
	h.intel.mu.Lock()
	h.intel.hudson["example.test"] = `{"employees":0,"users":0}`
	h.intel.mu.Unlock()
	h.scan(tg.ID)
	open = h.findingsOf("open")
	for k, stays := range map[string]bool{"threat:feodo:203.0.113.11": false, "stealer:example.test": false, "threat:drop:203.0.113.12": true,
		"threat:phish:blog.example.test": true, "ransom:example.test:akira:www.example.test": true} {
		if _, ok := open[k]; ok != stays {
			t.Errorf("%s open=%v, want %v", k, ok, stays)
		}
	}

	// Switching one list off closes what only it could check.
	st, _ := h.store.LoadSettings()
	st.OpenPhishEnabled = false
	h.saveSettings(st)
	h.scan(tg.ID)
	open = h.findingsOf("open")
	if _, ok := open["threat:phish:blog.example.test"]; ok {
		t.Error("a phishing finding stayed open after its list was switched off")
	}
	if _, ok := open["threat:drop:203.0.113.12"]; !ok {
		t.Error("switching OpenPhish off closed a DROP finding")
	}
}

// A claim that matches by name only is reported once, not on every domain with that name.
func TestRansomClaimByNameIsReportedOnce(t *testing.T) {
	h, _ := threatLab(t)
	for _, d := range []string{"initech.test", "initech.example"} {
		h.dns.add(t, d+". 60 IN A 203.0.113.10")
		h.scan(h.addTarget(d, "").ID)
	}
	n := 0
	list, err := h.store.ListFindings("", "open")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if f.Kind == "ransomware-claim" {
			n++
			if f.Severity != "medium" || !strings.Contains(f.Detail, "matches by name only") {
				t.Errorf("%+v", f)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d findings for one claim", n)
	}
	if a, err := h.eng.Attention(); err != nil || len(a) != 1 || a[0].N != 1 || a[0].Severity != "medium" {
		t.Errorf("attention: %+v %v", a, err)
	}
}

func TestParseStealers(t *testing.T) {
	for _, b := range []string{`{}`, `{"message":"rate limited"}`, `[]`, `null`, `x`} {
		if r, err := parseStealers([]byte(b), "example.test"); err == nil {
			t.Errorf("%s taken as an answer: %+v", b, r)
		}
	}
	r, err := parseStealers([]byte(`{"employees":0,"users":3}`), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if sev, _ := r.finding("example.test"); sev != "medium" {
		t.Errorf("customers' logins only: %q", sev)
	}
	if sev, _ := (*StealerReport)(nil).finding("x"); sev != "" {
		t.Error("nothing checked, nothing found")
	}
}

func TestParseIndicator(t *testing.T) {
	for in, want := range map[string]Indicator{
		" 203.0.113.7 ":                      {"ip", "203.0.113.7"},
		"203[.]0[.]113[.]7":                  {"ip", "203.0.113.7"},
		"203.0.113.7:8443":                   {"ip", "203.0.113.7"},
		"::ffff:203.0.113.7":                 {"ip", "203.0.113.7"},
		"[2001:db8::1]:443":                  {"ip", "2001:db8::1"},
		"hxxps://Evil[.]example[.]com/a?b=c": {"domain", "evil.example.com"},
		"example.com/login":                  {"domain", "example.com"},
		"Example.COM.":                       {"domain", "example.com"},
		"cve-2024-3400":                      {"cve", "CVE-2024-3400"},
		"Acme Supplies Ltd":                  {"name", "Acme Supplies Ltd"},
	} {
		if got, ok := parseIndicator(in); !ok || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "ab", "http://", "javascript://%0a", "\x00\x01"} {
		if got, ok := parseIndicator(in); ok {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
	for _, c := range []struct {
		text, value string
		want        bool
	}{{"port 1.2.3.4:80", "1.2.3.4", true}, {"at 11.2.3.45", "1.2.3.4", false}, {"at 9.1.2.3.4", "1.2.3.4", false}, {"on 1.2.3.4. next", "1.2.3.4", true}, {"1.2.3.45 1.2.3.4", "1.2.3.4", true},
		{"www.example.com", "example.com", true}, {"badexample.com", "example.com", false}, {"example.com.evil.org", "example.com", false}} {
		if got := hasMention(c.text, c.value); got != c.want {
			t.Errorf("hasMention(%q, %q) = %v", c.text, c.value, got)
		}
	}
}

func TestThreatsPageAPIAndTools(t *testing.T) {
	e := newWebEnv(t)
	h := e.harness
	b := e.browser()
	b.setup("admin", "correct horse battery")
	if code, body, _ := b.get("/threats"); code != 200 || !strings.Contains(body, "No list has been downloaded yet") {
		t.Fatalf("empty page: %d", code)
	}
	if _, body, _ := b.get("/threats?q=203.0.113.11"); !strings.Contains(body, "NOT LISTED") || !strings.Contains(body, "Not checked, because") {
		t.Error("an answer without lists must say they were not checked")
	}

	fs := newFeedServer(t)
	recent := time.Now().UTC().AddDate(0, 0, -3).Format("2006-01-02")
	fs.body[feedKEV] = []byte(strings.Replace(string(kevFixture("CVE-2021-41773")), `"vulnerabilities":[`,
		`"vulnerabilities":[{"cveID":"CVE-2026-1111","vendorProject":"Acme","product":"Gate","vulnerabilityName":"Acme Gate <b>RCE</b>","dateAdded":"`+recent+`","knownRansomwareCampaignUse":"Known"},`, 1))
	h.eng.feeds.urls = fs.urls()
	h.eng.feeds.Refresh(testCtx(t), threatFeeds...)
	h.seedExample()
	h.dns.add(t, "bot.example.test. 60 IN A 203.0.113.11")
	h.src.addCert("bot.example.test")
	h.intel.idb["203.0.113.10"] = idbBody("203.0.113.10", []int{443}, []string{"CVE-2026-1111"}, nil)
	st, _ := e.store.LoadSettings()
	st.FeodoEnabled, st.KEVEnabled, st.RansomwareEnabled = true, true, true
	h.saveSettings(st)
	h.scan(h.addTarget("example.test", "").ID)

	// After a restart the page reads the stored lists, without a download.
	h.eng.feeds.mu.Lock()
	h.eng.feeds.loaded = map[string]time.Time{}
	h.eng.feeds.mu.Unlock()
	fs.fail = true

	code, body, _ := b.get("/threats")
	for _, want := range []string{"criminal infrastructure", "CVE-2026-1111", "Acme Gate &lt;b&gt;RCE&lt;/b&gt;", "Initech Corp.", "RansomLook", "CC BY 4.0", `<strong>example.test</strong>`, "Spamhaus DROP"} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("page (%d) lacks %q", code, want)
		}
	}
	for q, want := range map[string][]string{
		"203[.]0[.]113[.]11":          {"LISTED", "Emotet", "bot.example.test", "Your findings about it"},
		"198.19.3.4":                  {"LISTED", "SBL1003"},
		"198.18.0.7":                  {"LISTED", "IPsum"},
		"https://blog.example.test/x": {"LISTED", "OpenPhish"},
		"CVE-2026-1111":               {"EXPLOITED", "used by ransomware", "Your assets that involve it"},
		"initech":                     {"INFORMATION FOUND", "qilin"},
		"192.0.2.1":                   {"NOT LISTED", "does not prove"},
		"<script>alert(1)</script>":   {"&lt;script&gt;", "NOT LISTED"},
		"ab":                          {"That is not an address"},
	} {
		code, body, _ := b.get("/threats?q=" + url.QueryEscape(q))
		for _, w := range want {
			if code != 200 || !strings.Contains(body, w) {
				t.Errorf("lookup %q (%d) lacks %q", q, code, w)
			}
		}
		if strings.Contains(body, "<script>alert") {
			t.Errorf("lookup %q is not escaped", q)
		}
	}
	if code, _, _ := e.browser().get("/threats"); code == 200 {
		t.Error("the page must need a sign-in")
	}

	tok := makeToken(t, e, b, "ti", RoleViewer, "30")
	get := func(path string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if code, m := get("/api/v1/threats"); code != 200 || len(m["lists"].([]any)) != len(threatFeeds) || len(m["exploited_on_your_assets"].([]any)) != 1 || len(m["findings"].([]any)) == 0 {
		t.Errorf("GET /threats: %d %v", code, m)
	}
	if code, m := get("/api/v1/threats/lookup?indicator=203.0.113.11"); code != 200 || m["listed"] != true || m["type"] != "ip" || len(m["findings"].([]any)) == 0 {
		t.Errorf("lookup: %d %v", code, m)
	}
	if code, _ := get("/api/v1/threats/lookup?indicator="); code != 400 {
		t.Errorf("empty indicator: %d", code)
	}
	if r := mcpCallTool(t, e, tok, "lookup_threat", map[string]any{"indicator": "CVE-2026-1111"}); r.Result.IsError || !strings.Contains(string(r.Result.Struct), "CISA KEV") {
		t.Errorf("lookup_threat: %+v", r)
	}
	if r := mcpCallTool(t, e, tok, "threat_overview", nil); r.Result.IsError || !strings.Contains(string(r.Result.Struct), "ransomware_claims") {
		t.Errorf("threat_overview: %+v", r)
	}
	if r := mcpCallTool(t, e, tok, "lookup_threat", map[string]any{"indicator": "x"}); !r.Result.IsError {
		t.Error("a bad indicator must be an error")
	}
}
