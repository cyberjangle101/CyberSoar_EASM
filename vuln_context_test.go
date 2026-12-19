package main

import (
	"strings"
	"testing"
	"time"
)

func TestCVENoteAddsEPSSAndKEV(t *testing.T) {
	h := newHarness(t)
	epssCache.Lock()
	epssCache.m["CVE-2021-44228"] = epssScore{Score: 0.97, At: time.Now()}
	epssCache.Unlock()
	t.Cleanup(func() {
		epssCache.Lock()
		delete(epssCache.m, "CVE-2021-44228")
		epssCache.Unlock()
	})
	h.eng.feeds.mu.Lock()
	if h.eng.feeds.kev == nil {
		h.eng.feeds.kev = map[string]KEVEntry{}
	}
	h.eng.feeds.kev["CVE-2021-44228"] = KEVEntry{Name: "Log4Shell", Added: "2021-12-10"}
	h.eng.feeds.mu.Unlock()

	got := h.eng.cveNote("vulnerable to CVE-2021-44228 on the host")
	for _, want := range []string{"EPSS 97%", "CISA KEV since 2021-12-10"} {
		if !strings.Contains(got, want) {
			t.Errorf("note %q lacks %q", got, want)
		}
	}
	if n := strings.Count(got, "CVE-2021-44228:"); n != 1 {
		t.Errorf("CVE listed %d times", n)
	}
	if plain := "no vulnerabilities here"; h.eng.cveNote(plain) != plain {
		t.Error("a detail without a known CVE must be unchanged")
	}
}

func TestReportAppliesDetailNote(t *testing.T) {
	h := newHarness(t)
	tx, err := h.store.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.UpsertFinding("example.test", "k1", "known-vuln", "high", "h.example.test", "CVE-2021-44228", "src", nowUTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rep, err := BuildReportOpts(h.store, "", time.Now().Add(-time.Hour), 0, ReportOpts{DetailNote: func(d string) string { return d + " [note]" }})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) == 0 || !strings.Contains(rep.Findings[0].Detail, "[note]") {
		t.Fatalf("the detail note was not applied: %+v", rep.Findings)
	}
}
