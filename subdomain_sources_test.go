package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseSubdomainCenter(t *testing.T) {
	hosts, err := parseSubdomainCenter(strings.NewReader(`["a.example.test","b.example.test"]`))
	if err != nil || len(hosts) != 2 || hosts[1] != "b.example.test" {
		t.Fatalf("got %v %v", hosts, err)
	}
	if _, err := parseSubdomainCenter(strings.NewReader(`{"not":"a list"}`)); err == nil {
		t.Error("a JSON object was accepted as a name list")
	}
	if hosts, err := parseSubdomainCenter(strings.NewReader(`[]`)); err != nil || len(hosts) != 0 {
		t.Errorf("empty list: %v %v", hosts, err)
	}
}

func TestParseCommonCrawl(t *testing.T) {
	body := "{\"url\":\"https://www.example.test/a\"}\n{\"url\":\"http://mail.example.test/\"}\n" +
		"{\"url\":\"https://www.example.test/b\"}\nNo Captures found for: *.example.test\n"
	hosts, err := parseCommonCrawl(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || hosts[0] != "www.example.test" || hosts[1] != "mail.example.test" {
		t.Fatalf("got %v (duplicates or a host outside the domain would be a bug)", hosts)
	}
}

func TestParseRapidDNS(t *testing.T) {
	html := `<table><tr><td>www.example.test</td><td>203.0.113.9</td><td>192.0.2.1</td></tr>` +
		`<tr><td>not a host name!</td><td>x</td></tr><tr><td>mail.example.test</td><td>203.0.113.10</td></tr></table>`
	hosts, err := parseRapidDNS(strings.NewReader(html))
	if err != nil || len(hosts) != 2 || hosts[0] != "www.example.test" || hosts[1] != "mail.example.test" {
		t.Fatalf("got %v %v", hosts, err)
	}
}

func TestParseThreatMiner(t *testing.T) {
	hosts, err := parseThreatMiner(strings.NewReader(`{"status_code":"200","results":["a.example.test","b.example.test"]}`))
	if err != nil || len(hosts) != 2 || hosts[0] != "a.example.test" {
		t.Fatalf("got %v %v", hosts, err)
	}
	if hosts, err := parseThreatMiner(strings.NewReader(`{"status_code":"404","status_message":"No DNS entries found"}`)); err != nil || len(hosts) != 0 {
		t.Errorf("an empty answer: %v %v", hosts, err)
	}
	if _, err := parseThreatMiner(strings.NewReader(`not json`)); err == nil {
		t.Error("garbage accepted")
	}
}

func TestCommonCrawlUsesTheNewestIndex(t *testing.T) {
	var srv *httptest.Server
	oldAsked := false
	mux := http.NewServeMux()
	mux.HandleFunc("/collinfo.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"CC-MAIN-2026-50","cdx-api":"` + srv.URL + `/CC-MAIN-2026-50-index"},{"id":"CC-MAIN-old","cdx-api":"` + srv.URL + `/CC-MAIN-old-index"}]`))
	})
	mux.HandleFunc("/CC-MAIN-2026-50-index", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{\"url\":\"https://new.example.test/x\"}\n"))
	})
	mux.HandleFunc("/CC-MAIN-old-index", func(w http.ResponseWriter, _ *http.Request) {
		oldAsked = true
		http.Error(w, "nope", 500)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	d := NewDiscoverer(DefaultSettings().RuntimeWith(Secrets{}), testLogger(t))
	d.urls.commoncrawl = srv.URL + "/"
	hosts, err := d.fetchCommonCrawl(testCtx(t), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0] != "new.example.test" {
		t.Fatalf("got %v", hosts)
	}
	if oldAsked {
		t.Error("an older index collection was queried")
	}
}
