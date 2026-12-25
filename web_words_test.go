package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Text saved in the wrong encoding shows as stray accented letters on the page: no source file may hold it.
func TestNoGarbledText(t *testing.T) {
	bad := []string{"\u00e2\u2020", "\u00e2\u20ac", "\u00c3\u00a9", "\u00c2\u00b7", "\ufffd"}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "testdata" || n == "out" {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(p) {
		case ".go", ".html", ".js", ".css", ".md", ".ps1":
		default:
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(raw), "\n") {
			for _, b := range bad {
				if strings.Contains(line, b) {
					t.Errorf("%s:%d holds garbled text (%q)", p, i+1, b)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStatusAndCountWords(t *testing.T) {
	for in, want := range map[string]string{"open": "Open", "ack": "Risk accepted", "resolved": "Resolved", "other": "other"} {
		if got := statusLabel(in); got != want {
			t.Errorf("statusLabel(%q) = %q", in, got)
		}
	}
	for n, want := range map[int]string{0: "0 entries", 1: "1 entry", 2: "2 entries"} {
		if got := countOf(n, "entry", "entries"); got != want {
			t.Errorf("countOf(%d) = %q", n, got)
		}
	}
}

// The pages say "domain", never "entity", show readable statuses, and name the account link for screen readers.
func TestPageWording(t *testing.T) {
	e := newWebEnv(t)
	e.addTarget("example.test", "")
	insertFinding(t, e, "k1", "exposed-service", "a.example.test", "SSH", "Shodan")
	a := e.browser()
	a.setup("admin", "correct horse battery")
	for _, p := range []string{"/", "/findings", "/assets", "/events", "/search?q=example", "/report", "/audit"} {
		c, body, _ := a.get(p)
		if c != 200 || strings.Contains(strings.ToLower(body), "entit") || strings.Contains(body, "(s)") {
			t.Errorf("%s: %d, still says entity or (s)", p, c)
		}
		if !strings.Contains(body, `aria-label="My account: admin"`) {
			t.Errorf("%s: the account link has no name on phones", p)
		}
	}
	if _, body, _ := a.get("/findings"); !strings.Contains(body, `<span class="badge st-open">Open</span>`) {
		t.Error("the findings table does not show a readable status")
	}
}
