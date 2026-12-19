package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMetricLabelEscaping(t *testing.T) {
	for in, want := range map[string]string{
		`plain`:       `plain`,
		`a"b`:         `a\"b`,
		`a\b`:         `a\\b`,
		"a\nb":        `a\nb`,
		`dns:1.1.1.1`: `dns:1.1.1.1`,
	} {
		if got := metricLabel(in); got != want {
			t.Errorf("metricLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMetricsRequireSignInOrToken(t *testing.T) {
	e := newWebEnv(t)
	resp, err := http.Get(e.srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated /metrics: %d %v", resp.StatusCode, resp.Header)
	}

	// A bearer token (what a Prometheus scraper would use) works.
	hash, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := e.store.CreateUser("prom", hash, RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	const plain = "easm_prom token value 123"
	if _, err := e.store.CreateToken(uid, "scrape", RoleViewer, plain, ""); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+plain)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	body := string(raw)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("token /metrics: %d %v", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{"easm_up 1", `easm_info{version="`, "easm_targets ", "easm_goroutines "} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	if strings.Contains(body, "easm_prom") {
		t.Error("the token leaked into the metrics")
	}

	// A bad token is refused.
	req, _ = http.NewRequest("GET", e.srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer easm_wrong token value")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", resp.StatusCode)
	}

	// A signed-in session works too.
	b := e.signedIn("vie", RoleViewer)
	if code, mbody, _ := b.get("/metrics"); code != 200 || !strings.Contains(mbody, "easm_up 1") {
		t.Fatalf("session /metrics: %d", code)
	}
}

func TestMetricsIncludeConnectorHealth(t *testing.T) {
	e := newWebEnv(t)
	e.eng.Health().Record("dns:1.1.1.1:53", "scan", true, 12*time.Millisecond, nil)
	e.eng.Health().Record(`weird"connector`, "check", false, 30*time.Millisecond, errors.New("boom"))
	b := e.signedIn("vie", RoleViewer)
	_, body, _ := b.get("/metrics")
	for _, want := range []string{
		`easm_connector_up{connector="dns:1.1.1.1:53"} 1`,
		`easm_connector_up{connector="weird\"connector"} 0`,
		`easm_connector_latency_seconds{connector="dns:1.1.1.1:53"} 0.012`,
		`easm_connector_last_failure_timestamp_seconds{connector="weird\"connector"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}
