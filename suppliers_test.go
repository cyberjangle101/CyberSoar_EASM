package main

import (
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSuppliers(t *testing.T) {
	for _, c := range []struct {
		in, name, domain string
	}{
		{"Acme Dental GmbH, https://www.Acme-Dental.example/about", "Acme Dental GmbH", "acme-dental.example"},
		{"Acme, Inc.", "Acme, Inc.", ""},
		{"Acme, Inc.\tacme.co.uk", "Acme, Inc.", "acme.co.uk"},
		{`"Acme S.A.";"acme.fr"`, "Acme S.A.", "acme.fr"},
		{"shop.fabrikam.example", "shop.fabrikam.example", "fabrikam.example"},
		{"Acme S.A", "Acme S.A", ""},
		{"Acme, 192.0.2.1", "Acme, 192.0.2.1", ""},
	} {
		got, bad := parseSuppliers("\r\n" + c.in + "\r\n")
		if len(got) != 1 || len(bad) != 0 || got[0].Name != c.name || got[0].Domain != c.domain {
			t.Errorf("%q: %+v, refused %q", c.in, got, bad)
		}
	}
	got, bad := parseSuppliers("The Group Ltd\nHP\nhp\n , \n")
	if len(got) != 1 || got[0].Name != "HP" || len(bad) != 1 {
		t.Errorf("got %+v, refused %q", got, bad)
	}
}

func TestMatchSuppliers(t *testing.T) {
	list := []Supplier{{ID: 1, Name: "Acme Dental GmbH", Domain: "acme-dental.example"}, {ID: 2, Name: "HP"}, {ID: 3, Name: "Quiet Ltd"}}
	claim := func(victim string, domains, mention []string) RansomClaim {
		return RansomClaim{Group: "g", Victim: victim, Date: "2026-12-01", Domains: domains, Mention: mention}
	}
	got := matchSuppliers(list, []RansomClaim{
		claim("ACME DENTAL", nil, nil), claim("acme-dental.example", []string{"acme-dental.example"}, nil), claim("Other", nil, []string{"acme-dental.example"}),
		claim("Acme", nil, nil), claim("Acme Dental Supplies", nil, nil), claim("H.P. Inc", nil, nil),
	}, "now")
	how := map[int64][]string{}
	for id, l := range got {
		for _, c := range l {
			how[id] = append(how[id], c.How)
		}
	}
	if want := map[int64][]string{1: {claimByName, claimByDomain, claimByMention}, 2: {claimByName}}; !reflect.DeepEqual(how, want) {
		t.Errorf("got %v, want %v", how, want)
	}
}

// A new claim about a supplier is stored and alerted once, with no domain monitored.
func TestSupplierWatchAlertsOnce(t *testing.T) {
	h := newHarness(t)
	fs := newFeedServer(t)
	h.eng.feeds.urls = fs.urls()
	st, _ := h.store.LoadSettings()
	st.RansomwareEnabled = true
	st.PublicURL = "https://easm.example"
	h.saveSettings(st)
	check := func() {
		t.Helper()
		if err := h.eng.watchSuppliers(testCtx(t)); err != nil {
			t.Fatal(err)
		}
	}
	before := len(h.mails())
	check()
	if !h.eng.feeds.Loaded(feedRansom).IsZero() {
		t.Error("the list was downloaded with nobody to watch")
	}
	list, _ := parseSuppliers("Some Supplier Limited\nInitech, initech.test\nQuiet Partner")
	if _, err := h.store.AddSuppliers(list, "ann"); err != nil {
		t.Fatal(err)
	}
	check()
	check() // nothing new
	ms := h.mails()[before:]
	if len(ms) != 1 {
		t.Fatalf("%d alert mails", len(ms))
	}
	m := ms[0]
	for _, want := range []string{"2 ransomware claim(s) about your suppliers", "https://easm.example/suppliers", "Some Supplier Ltd", "qilin", "matches by name only"} {
		if !strings.Contains(m.Subject+m.Plain, want) {
			t.Errorf("mail lacks %q:\n%s\n%s", want, m.Subject, m.Plain)
		}
	}
	if strings.Contains(m.Subject+m.Plain+m.HTML, "domain(s)") || !strings.Contains(m.HTML, "about your suppliers") {
		t.Errorf("a supplier alert speaks of your domains:\n%s", m.Plain)
	}
	if evs, _, err := h.store.ListEvents(EventFilter{Kind: supplierKind, Limit: 10}); err != nil || len(evs) != 2 || evs[0].Root != "" {
		t.Errorf("events: %+v", evs)
	}
	if f, _ := h.store.ListFindings("", ""); len(f) != 0 {
		t.Errorf("suppliers must not raise findings: %+v", f)
	}

	// a claim stays after the public list drops it, and goes with the supplier
	h.eng.feeds.mu.Lock()
	h.eng.feeds.claims = nil
	h.eng.feeds.mu.Unlock()
	check()
	sup, err := h.store.ListSuppliers()
	if err != nil || len(sup) != 3 || sup[0].Name != "Initech" || len(sup[0].Claims) != 1 || sup[2].Name != "Quiet Partner" {
		t.Fatalf("%+v %v", sup, err)
	}
	if _, err := h.store.DeleteSupplier(sup[0].ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := h.store.db.QueryRow(`SELECT COUNT(*) FROM supplier_claims`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d claims left, %v", n, err)
	}
	if k, err := h.store.RecordSupplierClaims(sup[:1], map[int64][]SupplierClaim{sup[0].ID: {{Key: "x", Found: nowUTC()}}}, true); k != 0 || err != nil {
		t.Errorf("a claim about a removed supplier was stored: %d %v", k, err)
	}

	st.RansomwareEnabled = false
	h.saveSettings(st)
	at := h.eng.feeds.Loaded(feedRansom)
	h.eng.feeds.mu.Lock()
	h.eng.feeds.loaded[feedRansom] = time.Now().Add(-48 * time.Hour)
	h.eng.feeds.mu.Unlock()
	check()
	if h.eng.feeds.Loaded(feedRansom).After(at) {
		t.Error("downloaded although switched off")
	}
}

func TestSupplierLimit(t *testing.T) {
	h := newHarness(t)
	var l []Supplier
	for i := 0; i <= maxSuppliers; i++ {
		l = append(l, Supplier{Name: "Firm " + itoa(int64(i))})
	}
	if _, err := h.store.AddSuppliers(l, "x"); err == nil {
		t.Fatal("no limit")
	}
	if got, _ := h.store.ListSuppliers(); len(got) != 0 {
		t.Errorf("a refused list was partly saved: %d", len(got))
	}
	if a, err := h.store.AddSuppliers(l[1:], "x"); err != nil || len(a) != maxSuppliers {
		t.Errorf("%d %v", len(a), err)
	}
}

func TestSuppliersPageRolesAPIAndTool(t *testing.T) {
	e := newWebEnv(t)
	h := e.harness
	b := e.browser()
	b.setup("admin", "correct horse battery")
	an, vw := e.signedIn("ann", RoleAnalyst), e.signedIn("vic", RoleViewer)
	an.get("/account")
	vw.get("/account")
	if _, body, _ := vw.get("/suppliers"); !strings.Contains(body, "switched off") || strings.Contains(body, "<textarea") {
		t.Error("viewer's empty page")
	}
	st, _ := e.store.LoadSettings()
	st.RansomwareEnabled = true
	h.saveSettings(st)
	fs := newFeedServer(t)
	h.eng.feeds.urls = fs.urls()
	h.eng.feeds.Refresh(testCtx(t), feedRansom)

	form := func(s string) url.Values { return url.Values{"suppliers": {s}} }
	if c, body, _ := vw.post("/suppliers", form("Acme")); c != http.StatusForbidden || strings.Contains(body, "CSRF") {
		t.Errorf("viewer add: %d", c)
	}
	an.post("/suppliers", form("Some Supplier Ltd\n<b>Quiet</b> Partner, quiet.example\nThe Group"))
	_, body, _ := an.get("/suppliers")
	for _, want := range []string{"2 supplier(s) added", "1 ransomware claim(s) already found", "Not added", "POSSIBLE", "None found", "quiet.example", "CC BY 4.0"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "<b>Quiet") {
		t.Error("supplier name not escaped")
	}
	if p, _ := e.store.PendingEvents(); len(p) != 0 {
		t.Errorf("claims shown on the page are alerted as well: %+v", p)
	}
	if _, ev, _ := an.get("/events?kind=" + supplierKind); !strings.Contains(ev, "Some Supplier Ltd") || !strings.Contains(ev, `href="/suppliers">Supplier<`) {
		t.Error("the event is not in the change log")
	}
	sup, _ := e.store.ListSuppliers()
	id := itoa(sup[0].ID)
	for _, p := range []string{"/review", "/delete"} {
		if c, _, _ := vw.post("/suppliers/"+id+p, nil); c != http.StatusForbidden {
			t.Errorf("viewer %s: %d", p, c)
		}
	}
	an.post("/suppliers/"+id+"/review", nil)
	if _, body, _ = vw.get("/suppliers"); !strings.Contains(body, "Reviewed by ann") || strings.Contains(body, "to review") {
		t.Error("review not shown")
	}

	tok := makeToken(t, e, b, "ti", RoleViewer, "30")
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/suppliers", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	api, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tool := mcpCallTool(t, e, tok, "list_suppliers", nil)
	for from, got := range map[string]string{"API": string(api), "tool": string(tool.Result.Struct)} {
		for _, want := range []string{`"with_claims":1`, `"to_review":0`, `"matched_by":"name"`, `"group":"play"`} {
			if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(got, " ", ""), "\n", ""), want) {
				t.Errorf("%s lacks %s: %s", from, want, got)
			}
		}
	}

	an.post("/suppliers/"+id+"/delete", nil)
	if sup, _ = e.store.ListSuppliers(); len(sup) != 1 {
		t.Errorf("%d suppliers after removal", len(sup))
	}
	if c, _, _ := an.post("/suppliers/"+id+"/delete", nil); c != http.StatusNotFound {
		t.Errorf("removing twice: %d", c)
	}
	_, au, _ := b.get("/audit")
	for _, a := range []string{"supplier.add", "supplier.review", "supplier.remove"} {
		if !strings.Contains(au, a) {
			t.Errorf("%s not audited", a)
		}
	}
}

func TestSupplierLinksInChannels(t *testing.T) {
	ev := Event{Kind: supplierKind, Host: "Acme Ltd", Severity: "medium", Detail: "d"}
	if l := groupLink("https://e.example", []Event{ev}); l != "https://e.example/suppliers" {
		t.Error(l)
	}
	if l := groupLink("", []Event{ev}); l != "" {
		t.Error(l)
	}
	own := Event{Kind: "tls-expired", Root: "a.test"}
	if l := groupLink("https://e.example", []Event{own}); !strings.Contains(l, "id=a.test") {
		t.Error(l)
	}
}
