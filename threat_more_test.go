package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMoreThreatListParsers(t *testing.T) {
	fx := threatFixtures()
	if l, err := parseDomainList(fx[feedDomains]); err != nil || containsStr(l, "github.io") || !containsStr(l, "evil-cdn.example") {
		t.Errorf("domains: %d %v", len(l), err)
	}
	if l, err := parseDROPMin(fx[feedDROP6], 5); err != nil || len(l) != 31 {
		t.Errorf("DROP v6: %d %v", len(l), err)
	}
	if l, err := parseASNDROP(fx[feedASNDROP]); err != nil || len(l) != 31 || l[0] != (ASNDrop{64666, "BADNET"}) {
		t.Errorf("ASN-DROP: %v %v", l, err)
	}
	cut := fx[feedASNDROP][:len(fx[feedASNDROP])/2]
	if _, err := parseASNDROP(cut[:strings.LastIndex(string(cut), "\n")]); err == nil {
		t.Error("an ASN-DROP list cut short was accepted")
	}
	if m, err := parseC2Intel(fx[feedC2Intel]); err != nil || m["203.0.113.13"] != "Cobalt Strike" {
		t.Errorf("C2Intel: %d %v", len(m), err)
	}
	m, err := parseMetasploit(fx[feedMetasploit])
	if err != nil || !m["CVE-2021-41773"].reliable() || m["CVE-2010-1000"].reliable() {
		t.Errorf("Metasploit: %d %v", len(m), err)
	}
	for _, c := range []string{"CVE-2016-5195", "CVE-2014-0160"} {
		if _, ok := m[c]; ok {
			t.Errorf("%s has only a local exploit or a scanner, not a remote exploit", c)
		}
	}
	if l, err := parseNuclei(fx[feedNuclei]); err != nil || len(l) != 121 {
		t.Errorf("Nuclei: %d %v", len(l), err)
	}
	for name, parse := range map[string]func([]byte) error{
		"domains": func(b []byte) error { _, e := parseDomainList(b); return e }, "asn": func(b []byte) error { _, e := parseASNDROP(b); return e },
		"c2": func(b []byte) error { _, e := parseC2Intel(b); return e }, "msf": func(b []byte) error { _, e := parseMetasploit(b); return e },
		"nuclei": func(b []byte) error { _, e := parseNuclei(b); return e }, "retire": func(b []byte) error { _, e := parseRetire(b); return e },
	} {
		for _, page := range []string{"", "<html><body>Service unavailable</body></html>", "{}"} {
			if parse([]byte(page)) == nil {
				t.Errorf("%s accepted %q", name, page)
			}
		}
	}
}

func TestRetireRules(t *testing.T) {
	libs, err := parseRetire(threatFixtures()[feedRetire])
	if err != nil {
		t.Fatal(err)
	}
	r := compileJSRules(libs)
	page := func(src string) []jsUse { return r.inPage([]byte(`<script src="` + src + `"></script>`)) }
	for _, c := range []struct{ src, slug, sev, want string }{
		{"https://cdn.example/npm/vue@2.6.10/dist/vue.min.js", "vue", "low", "1 published security hole (CVE-2024-9506: ReDoS), fixed in 3.0.0"},
		{"https://cdn.example/npm/vue@2.5.0/dist/vue.min.js", "vue", "medium", "2 published security holes (GHSA-x: XSS), fixed in 3.0.0"},
		{"/old-1.2.js", "old", "low", "no fix for this version line"},
		{"https://cdn.example/npm/vue@3.4.0/dist/vue.min.js", "", "", ""},
		{"/x-1.0.js", "", "", ""}, // the project's own example
	} {
		got := r.problems(page(c.src), nil)
		if c.slug == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", c.src, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Slug != c.slug || got[0].Severity != c.sev || !strings.Contains(got[0].Detail, c.want) {
			t.Errorf("%s: %+v", c.src, got)
		}
	}
	if u := r.inScript([]byte("/*!\n * Vue.js v2.6.10\n */"), "/app.js"); len(u) != 1 || u[0].Version != "2.6.10" {
		t.Errorf("banner: %+v", u)
	}
	// The built-in list and Retire.js know jQuery: it is reported once.
	uses := page("/jquery-3.4.1.min.js")
	if done := vulnerableJS(uses); len(done) != 1 || len(r.problems(uses, done)) != 0 {
		t.Errorf("jQuery reported twice: %+v", done)
	}
	var none *jsRules
	if none.inPage([]byte("x")) != nil || none.inScript(nil, "") != nil || none.problems(uses, nil) != nil {
		t.Error("nil rules must find nothing")
	}
}

func TestMoreThreatFindings(t *testing.T) {
	h, fs := threatLab(t)
	st, _ := h.store.LoadSettings()
	st.BadDomainsEnabled, st.C2IntelEnabled, st.ExploitsEnabled = true, true, true
	h.saveSettings(st)
	h.dns.add(t, "c2.example.test. 60 IN A 203.0.113.13")
	h.dns.add(t, "asn.example.test. 60 IN A 203.0.113.14")
	h.dns.add(t, "old.example.test. 60 IN A 203.0.113.10")
	h.dns.add(t, "go.example.test. 60 IN CNAME track.evil-cdn.example.")
	h.dns.add(t, "track.evil-cdn.example. 60 IN A 203.0.113.10")
	h.dns.add(t, "docs.example.test. 60 IN CNAME us.github.io.")
	h.dns.add(t, "us.github.io. 60 IN A 203.0.113.10")
	h.dns.addIP(t, "203.0.113.13", 64500, "203.0.113.0/24", "EXAMPLE")
	h.dns.addIP(t, "203.0.113.14", 64666, "203.0.113.14/32", "BADNET")
	h.src.addCert("c2.example.test", "asn.example.test", "old.example.test", "go.example.test", "docs.example.test")
	h.intel.idb["203.0.113.10"] = idbBody("203.0.113.10", []int{443}, []string{"CVE-2019-0001", "CVE-2021-41773"}, nil)
	tg := h.addTarget("example.test", "")
	if tg = h.scan(tg.ID); tg.LastStatus != "ok" {
		t.Fatalf("scan: %s %s", tg.LastStatus, tg.LastError)
	}
	open := h.findingsOf("open")
	want := map[string][]string{
		"threat:c2intel:203.0.113.13":    {"high", "c2.example.test", "Cobalt Strike"},
		"threat:asndrop:203.0.113.14":    {"high", "asn.example.test", "AS64666 BADNET"},
		"threat:domain:old.example.test": {"medium", "old.example.test", "HaGeZi"},
		"threat:alias:go.example.test":   {"high", "go.example.test", "evil-cdn.example is on"},
		"vuln:203.0.113.10":              {"high", "", "ready-made public tool (Metasploit): CVE-2021-41773 (exploit/multi/http/apache_normalize_path_rce). Public scanners (Nuclei) test for 1"},
	}
	for k, w := range want {
		if f, ok := open[k]; !ok || f.Severity != w[0] || w[1] != "" && f.Host != w[1] || !strings.Contains(f.Detail, w[2]) {
			t.Errorf("%s: %+v", k, f)
		}
	}
	if _, ok := open["threat:alias:docs.example.test"]; ok {
		t.Error("a shared hosting domain condemned its customer")
	}
	for k := range want {
		if f := open[k]; strings.HasPrefix(k, "threat:") && len(evidenceLinks(&f, "", nil)) == 0 {
			t.Errorf("%s has no evidence link", k)
		}
	}

	// Lists that cannot be read any more close nothing; current ones without the entry do.
	names := []string{feedDomains, feedC2Intel, feedASNDROP}
	age := func(d time.Duration) {
		h.eng.feeds.mu.Lock()
		defer h.eng.feeds.mu.Unlock()
		for _, n := range names {
			h.eng.feeds.loaded[n] = time.Now().Add(-d)
		}
	}
	age(threatListMaxAge + time.Hour)
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	h.scan(tg.ID)
	open = h.findingsOf("open")
	for k := range want {
		if _, ok := open[k]; !ok {
			t.Errorf("%s was closed although its list was not available", k)
		}
	}
	fs.mu.Lock()
	fs.fail = false
	fs.body[feedDomains] = []byte(strings.NewReplacer("old.example.test\n", "", "evil-cdn.example\n", "").Replace(string(fs.body[feedDomains])))
	fs.body[feedC2Intel] = []byte(strings.Replace(string(fs.body[feedC2Intel]), "203.0.113.13", "198.18.201.1", 1))
	fs.body[feedASNDROP] = []byte(strings.Replace(string(fs.body[feedASNDROP]), "64666", "64667", 1))
	fs.mu.Unlock()
	age(threatListMaxAge + time.Hour)
	h.scan(tg.ID)
	for k := range h.findingsOf("open") {
		if _, was := want[k]; was && strings.HasPrefix(k, "threat:") {
			t.Errorf("%s is still open after the lists dropped it", k)
		}
	}

	// The same lists answer lookups on the Threat intelligence page.
	s := &Server{store: h.store, eng: h.eng}
	for q, list := range map[string]string{"bad7.example.net": "HaGeZi TIF", "www.worse3.example": "HaGeZi TIF", "198.18.200.4": "C2IntelFeeds", "2001:db8:bad::1": "Spamhaus DROP", "CVE-2021-41773": "Metasploit"} {
		ind, _ := parseIndicator(q)
		a, err := s.lookupThreat(ind)
		if err != nil || !strings.Contains(fmt.Sprint(a.Hits), list) || !a.Listed {
			t.Errorf("%s: %+v %v", q, a, err)
		}
	}
}

func TestMaliciousScriptAndAIService(t *testing.T) {
	l := newWebLab(t)
	fs := newFeedServer(t)
	l.h.eng.feeds.urls = fs.urls()
	st, _ := l.h.store.LoadSettings()
	st.BadDomainsEnabled, st.RetireJSEnabled = true, true
	l.h.saveSettings(st)
	l.host("shop.example.test", "203.0.113.45")
	broken, env := false, "APP_KEY=x\nDB_PASSWORD=y\n"
	page, tags := `<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script><script src="//js.evil-cdn.example/a.js"></script><script src="https://cdn.fine.example/npm/vue@2.6.10/vue.js"></script>`, `{"models":[{"name":"llama","digest":"abc"}]}`
	l.serve("203.0.113.45", 80, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case broken:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case r.URL.Path == "/.env":
			_, _ = fmt.Fprint(w, env)
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<title>Shop</title>`+page)
		case r.URL.Path == "/api/tags" && tags != "":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, tags)
		default:
			http.NotFound(w, r)
		}
	}), nil, 0)
	tg := l.h.addTarget("example.test", "AS64500")
	l.h.scanN(tg.ID, 1)
	for kind, in := range map[string]string{"malicious-script": "polyfill.io attack", "exposed-ai-service": "Ollama answers without a sign-in"} {
		if f := l.findingFor(kind, "shop.example.test"); f == nil || f.Severity != "high" {
			t.Errorf("%s (%s): %+v", kind, in, f)
		}
	}
	for _, in := range []string{"polyfill.io attack", "js.evil-cdn.example"} {
		if f := l.findingFor("malicious-script", in); f == nil {
			t.Errorf("no finding about %s", in)
		}
	}
	if l.findingFor("vulnerable-js-library", "vue 2.6.10") == nil {
		t.Error("the Retire.js rules were not used")
	}
	before := l.openKinds()
	broken = true // a site that is busy for a moment has not been fixed
	l.h.scanN(tg.ID, 1)
	broken = false
	for _, kind := range []string{"malicious-script", "exposed-ai-service", "vulnerable-js-library", "exposed-path"} {
		if n := l.openKinds()[kind]; n == 0 || n != before[kind] {
			t.Errorf("%s: %d open while the site was busy, %d before", kind, n, before[kind])
		}
	}
	page, tags, env = "", "", ""
	l.h.scanN(tg.ID, 1)
	if k := l.openKinds(); k["malicious-script"]+k["exposed-ai-service"]+k["vulnerable-js-library"]+k["exposed-path"] != 0 {
		t.Errorf("still open after the fix: %v", k)
	}
}

func TestAIServiceSignatures(t *testing.T) {
	answers := map[string]string{
		"/api/tags": `{"models":[{"name":"x","digest":"d"}]}`, "/v1/models": `{"object":"list","data":[{"id":"m","object":"model"}]}`,
		"/api/contents": `{"name":"","last_modified":"x","type":"directory","writable":true}`, "/api/version": `{"version":"4","ray_version":"2.9","ray_commit":"c"}`,
		"/system_stats": `{"system":{"comfyui_version":"0.3"}}`, "/ajax-api/2.0/mlflow/experiments/search?max_results=1": `{"experiments":[{"artifact_location":"x"}]}`,
		"/collections": `{"result":{"collections":[]},"status":"ok","time":0.1}`, "/v1/meta": `{"hostname":"http://x","modules":{},"version":"1"}`,
		"/api/v2/heartbeat": `{"nanosecond heartbeat":1}`,
	}
	for _, a := range aiServices {
		if !a.Test(answers[a.Path]) {
			t.Errorf("%s does not recognise %s", a.Path, a.Name)
		}
		for _, other := range []string{`{}`, `{"error":"unauthorized"}`, `{"version":"1.2.3"}`, `{"status":"ok"}`} {
			if a.Test(other) {
				t.Errorf("%s matches %s", a.Path, other)
			}
		}
	}
}

func TestRouteCheck(t *testing.T) {
	h := newHarness(t)
	status, down, asked := "invalid_asn", false, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if down || r.URL.Query().Get("resource") != "64500" || r.URL.Query().Get("prefix") != "203.0.113.0/24" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": status, "validating_roas": []any{map[string]any{"origin": "64999", "prefix": "203.0.113.0/24"}}}})
	}))
	defer srv.Close()
	made := h.eng.newScanner
	h.eng.newScanner = func(cfg *Config, res *Resolver) *Scanner {
		s := made(cfg, res)
		s.asn.ripeURL = srv.URL
		return s
	}
	st, _ := h.store.LoadSettings()
	st.RPKIEnabled = true
	h.saveSettings(st)
	h.dns.add(t, "example.test. 60 IN A 203.0.113.10")
	h.dns.addIP(t, "203.0.113.10", 64500, "203.0.113.0/24", "EXAMPLE")
	tg := h.addTarget("example.test", "")
	h.scan(tg.ID)
	const key = "rpki:example.test:203.0.113.0/24"
	f, ok := h.findingsOf("open")[key]
	if !ok || f.Severity != "high" || f.Kind != "route-invalid" || !strings.Contains(f.Detail, "allows only AS64999") {
		t.Fatalf("hijacked route: %+v", f)
	}
	if len(evidenceLinks(&f, "", nil)) == 0 {
		t.Error("no evidence link")
	}
	h.scan(tg.ID)
	if asked != 1 {
		t.Errorf("asked %d times in a day", asked)
	}
	forget := func() { _ = h.store.setMeta(rpkiCacheKey, "{}") }
	forget()
	down = true
	h.scan(tg.ID)
	if _, ok := h.findingsOf("open")[key]; !ok {
		t.Error("closed although RIPEstat was down")
	}
	down, status = false, "invalid_length"
	h.scan(tg.ID)
	if f := h.findingsOf("open")[key]; f.Severity != "medium" {
		t.Errorf("wrong block size: %+v", f)
	}
	forget()
	status = "valid"
	h.scan(tg.ID)
	if _, ok := h.findingsOf("open")[key]; ok {
		t.Error("still open after the record was corrected")
	}
}

// Every format matches a made-up token of its own shape, and the finding never shows it.
func TestMoreSecretFormats(t *testing.T) {
	r := func(s string, n int) string { return strings.Repeat(s, n) }
	for what, v := range map[string]string{
		"a GitLab access token": "glp" + "at-" + r("a1", 10), "an npm access token": "np" + "m_" + r("a1", 18), "a PyPI upload token": "py" + "pi-AgEIcHlwaS5vcmc" + r("a", 60),
		"a Docker Hub access token": "dckr" + "_pat_" + r("a1b", 9), "a Hugging Face token": "h" + "f_" + r("ab", 17), "a Groq API key": "gs" + "k_" + r("a1", 26),
		"an xAI API key": "xa" + "i-" + r("a1", 40), "a Perplexity API key": "ppl" + "x-" + r("a1", 24), "an Amazon Bedrock API key": "AB" + "SK" + r("a1", 60),
		"a DigitalOcean token": "do" + "p_v1_" + r("a1", 32), "a Databricks token": "da" + "pi" + r("a1", 16), "a HashiCorp Vault token": "hv" + "s." + r("a1", 48),
		"a Shopify access token": "shp" + "at_" + r("a1", 16), "a Grafana service account token": "gl" + "sa_" + r("a1", 16) + "_" + r("a1", 4),
		"an Atlassian API token": "ATA" + "TT3" + r("a1", 93), "a Postman API key": "PM" + "AK-" + r("a1", 12) + "-" + r("a1", 17), "a Notion token": "nt" + "n_" + r("1", 11) + r("a", 35),
		"a Linear API key": "lin" + "_api_" + r("a1", 20), "a Sentry user token": "sn" + "tryu_" + r("a1", 32), "a RubyGems API key": "ruby" + "gems_" + r("a1", 24),
		"a 1Password service account token": "op" + "s_eyJ" + r("a1", 130), "an Azure Storage account key": "Account" + "Key=" + r("a1", 43) + "==",
		"a Discord webhook address":         "https://discord.com/api/web" + "hooks/" + r("1", 18) + "/" + r("a1", 34),
		"a Microsoft Teams webhook address": "https://acme.webhook.office.com/web" + "hookb2/" + r("a", 36) + "@" + r("b", 36) + "/Incoming" + "Webhook/" + r("a1", 16) + "/" + r("c", 36),
	} {
		hits := pageSecrets([]byte(`var k = "`+v+`";`), "https://x.example.test/")
		if len(hits) != 1 || hits[0].What != what {
			t.Errorf("%s: %+v", what, hits)
			continue
		}
		if len(hits[0].Masked) > 60 || strings.Contains(hits[0].Masked, v[len(v)-10:]) {
			t.Errorf("%s is not masked: %s", what, hits[0].Masked)
		}
	}
}
