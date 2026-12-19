package main

import (
	"strings"
	"testing"
)

func TestParseLocalQuery(t *testing.T) {
	domains := []string{"example.test", "other.test"}
	for _, c := range []struct {
		q        string
		sev      string
		target   string
		words    []string
		understd bool
	}{
		{"high findings on mail servers", "high", "", []string{"mail", "server"}, true},
		{"certificates for example.test", "", "example.test", []string{"certificate"}, true},
		{"what are my worst findings", "high", "", nil, true},
		{"medium or high ones at other.test", "medium", "other.test", nil, true},
		// Loose words parse as a text search; whether they are answered is decided
		// by localAnswer once the data is looked at (see TestLocalAnswerWithoutAModel).
		{"banana smoothie recipe", "", "", []string{"banana", "smoothie", "recipe"}, true},
		{"show me everything", "", "", []string{"everything"}, true},
	} {
		f, ok := parseLocalQuery(c.q, domains)
		if ok != c.understd || f.Severity != c.sev || f.Target != c.target {
			t.Errorf("%q: got %+v ok=%v; want sev=%q target=%q ok=%v", c.q, f, ok, c.sev, c.target, c.understd)
		}
		for _, w := range c.words {
			found := false
			for _, g := range f.Words {
				if g == w {
					found = true
				}
			}
			if !found {
				t.Errorf("%q: word %q missing from %v", c.q, w, f.Words)
			}
		}
	}
}

func TestLocalFilterMatches(t *testing.T) {
	f := localFilter{Severity: "high", Words: []string{"mail"}}
	if !f.matches(Finding{Severity: "high", Host: "mail.example.test", Kind: "x", Root: "example.test"}) {
		t.Error("a high finding on a mail host must match")
	}
	for _, bad := range []Finding{
		{Severity: "medium", Host: "mail.example.test"},
		{Severity: "high", Host: "www.example.test"},
	} {
		if f.matches(bad) {
			t.Errorf("matches %+v", bad)
		}
	}
	if !(localFilter{Target: "a.test"}).matches(Finding{Root: "a.test"}) || (localFilter{Target: "a.test"}).matches(Finding{Root: "b.test"}) {
		t.Error("target filter")
	}
}

func TestLocalSummary(t *testing.T) {
	if s := localSummary(nil); !strings.Contains(s, "No findings") {
		t.Errorf("empty summary: %q", s)
	}
	s := localSummary([]Finding{
		{Severity: "high", Host: "mail.example.test", Root: "example.test", Kind: "tls-expired"},
		{Severity: "medium", Host: "www.example.test", Root: "example.test", Kind: "x"},
		{Severity: "medium", Host: "b.example.test", Root: "example.test", Kind: "y"},
	})
	for _, want := range []string{"3 finding(s)", "1 high", "2 medium", "Most urgent:"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
}

// seedFindings puts two findings and two events into a test agent.
func seedFindings(t *testing.T, e *webEnv) {
	t.Helper()
	now := nowUTC()
	for _, row := range [][6]string{
		{"example.test", "tls-expired:mail.example.test", "tls-expired", "high", "mail.example.test", "the certificate expired"},
		{"other.test", "xss:www.other.test", "xss", "medium", "www.other.test", "a reflected parameter"},
	} {
		if _, err := e.store.db.Exec(`INSERT INTO findings(root,key,kind,severity,host,detail,status,first_seen,last_seen,source) VALUES(?,?,?,?,?,?,'open',?,?,'test')`,
			row[0], row[1], row[2], row[3], row[4], row[5], now, now); err != nil {
			t.Fatal(err)
		}
	}
	addEvents(t, e.store, Event{Root: "example.test", Kind: "subdomain", Severity: "info", Host: "new.example.test", Detail: "new sub-domain"})
}

func TestLocalAnswerWithoutAModel(t *testing.T) {
	e := newWebEnv(t)
	seedFindings(t, e)

	ans, ok, err := e.web.localAnswer("summarise my findings")
	if err != nil || !ok || !strings.Contains(ans, "2 finding(s)") {
		t.Fatalf("summary: %q %v %v", ans, ok, err)
	}
	ans, ok, _ = e.web.localAnswer("high findings")
	if !ok || !strings.Contains(ans, "1 open finding(s) match") || !strings.Contains(ans, "mail.example.test") || strings.Contains(ans, "other.test") {
		t.Fatalf("severity filter: %q", ans)
	}
	ans, ok, _ = e.web.localAnswer("findings for other.test")
	if !ok || !strings.Contains(ans, "other.test") || strings.Contains(ans, "mail.example.test") {
		t.Fatalf("target filter: %q", ans)
	}
	ans, ok, _ = e.web.localAnswer("what changed this week")
	if !ok || !strings.Contains(ans, "new sub-domain") {
		t.Fatalf("events: %q", ans)
	}
	if _, ok, _ := e.web.localAnswer("banana smoothie recipe"); ok {
		t.Error("an unrelated question must not be answered locally")
	}
}
