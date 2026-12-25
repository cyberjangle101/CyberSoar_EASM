package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFixStats(t *testing.T) {
	now := time.Now().UTC()
	ago := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).Format(time.RFC3339) }
	set := Settings{FixDaysHigh: 7}
	open := []Finding{{Severity: "high", Status: "open", Opened: ago(24 * 10)}, {Severity: "high", Status: "open", Opened: ago(24)},
		{Severity: "HIGH", Status: "open", Opened: ago(24 * 20), Due: now.AddDate(0, 0, 3).Format("2006-01-02")}, // its own date comes first
		{Severity: "low", Status: "open", Opened: ago(24 * 400)}}
	for i := range open {
		open[i].setFixBy(set)
	}
	fixed := []Finding{{Severity: "high", Opened: ago(30), LastSeen: ago(20)}, {Severity: "high", Opened: ago(100), LastSeen: ago(0)},
		{Severity: "high", Opened: ago(50), LastSeen: ago(20)}, {Severity: "medium", Opened: openedNever, LastSeen: ago(1)}}
	got := fixStats(open, fixed, set, now)
	if len(got) != 2 {
		t.Fatalf("want high and low only (a switched-off check is not a fix): %+v", got)
	}
	h, l := got[0], got[1]
	if h.Severity != "high" || h.Fixed != 3 || h.MedianHours < 29.9 || h.MedianHours > 30.1 || h.Open != 3 || h.Overdue != 1 || h.Oldest() != "20 days" || h.Target() != "7 days" {
		t.Errorf("high: %+v", h)
	}
	if l.Overdue != 0 || l.Typical() != "–" || l.Target() != "none" || l.Oldest() != "400 days" {
		t.Errorf("low: %+v", l)
	}
	if m := median([]float64{4, 1, 3, 2}); m != 2.5 {
		t.Errorf("median = %v", m)
	}
	for h, want := range map[float64]string{0.4: "under an hour", 1: "1 hour", 47: "47 hours", 49: "2 days"} {
		if g := hoursWords(true, h); g != want {
			t.Errorf("%v hours = %q, want %q", h, g, want)
		}
	}
}

// The clock starts again when a fixed finding comes back, and stops counting when a check is switched off.
func TestOpenedFollowsReopening(t *testing.T) {
	e := newWebEnv(t)
	e.addTarget("example.test", "")
	put := func(ts string) {
		t.Helper()
		tx, err := e.store.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.UpsertFinding("example.test", "k1", "lookalike-domain", "high", "h.example.test", "d", "", ts); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	get := func() Finding {
		t.Helper()
		fs, err := e.store.ListFindings("", "")
		if err != nil || len(fs) != 1 {
			t.Fatalf("%v %d", err, len(fs))
		}
		one, err := e.store.GetFinding(fs[0].ID)
		if err != nil || *one != fs[0] {
			t.Fatalf("GetFinding and ListFindings differ: %v %+v %+v", err, one, fs[0])
		}
		return fs[0]
	}
	put("2026-01-01T00:00:00Z")
	put("2026-01-05T00:00:00Z")
	if f := get(); f.Opened != "2026-01-01T00:00:00Z" {
		t.Errorf("seeing it again moved the opening: %+v", f)
	}
	// a database from before the column existed starts counting from first seen
	if _, err := e.store.db.Exec(`UPDATE findings SET opened=''`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrateStmts {
		if _, err := e.store.db.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			t.Fatal(err)
		}
	}
	if f := get(); f.Opened != f.FirstSeen {
		t.Errorf("after an upgrade: %+v", f)
	}
	if _, err := e.store.ResolveOpenFindingsOfKind("lookalike-domain"); err != nil {
		t.Fatal(err)
	}
	if f := get(); f.Opened != openedNever || f.Status != "resolved" {
		t.Errorf("switched off: %+v", f)
	}
	put("2026-03-01T00:00:00Z")
	if f := get(); f.Opened != "2026-03-01T00:00:00Z" || f.FirstSeen != "2026-01-01T00:00:00Z" || f.Status != "open" {
		t.Errorf("reopened: %+v", f)
	}
}

func TestTimeToFixTargets(t *testing.T) {
	e := newWebEnv(t)
	e.addTarget("example.test", "")
	admin := e.browser()
	admin.setup("admin", "correct horse battery")
	old, recent := time.Now().UTC().AddDate(0, 0, -40).Format(time.RFC3339), nowUTC()
	for k, ts := range map[string]string{"old": old, "new": recent} {
		if _, err := e.store.db.Exec(`INSERT INTO findings(key,root,kind,severity,scan_sev,host,detail,status,first_seen,last_seen,opened) VALUES(?,?,'login-portal','high','high',?,'d','open',?,?,?)`,
			k, "example.test", k+".example.test", ts, recent, ts); err != nil {
			t.Fatal(err)
		}
	}
	if _, body, _ := admin.get("/findings?assigned=overdue"); strings.Contains(body, "old.example.test") {
		t.Error("overdue without any target set")
	}
	st, _ := e.store.LoadSettings()
	form := settingsForm(st)
	for _, bad := range []string{"-1", "x", "99999"} {
		form.Set("fix_days_high", bad)
		admin.post("/settings", form)
		if s, _ := e.store.LoadSettings(); s.FixDaysHigh != 0 {
			t.Fatalf("%q accepted", bad)
		}
	}
	form.Set("fix_days_high", "30")
	admin.post("/settings", form)
	if s, _ := e.store.LoadSettings(); s.FixDaysHigh != 30 || s.FixDaysLow != 0 {
		t.Fatalf("not saved: %d %d", s.FixDaysHigh, s.FixDaysLow)
	}
	if _, home, _ := admin.get("/"); !strings.Contains(home, `<a href="/findings?assigned=overdue">1 finding past its due date</a>`) {
		t.Error("the dashboard does not point at the overdue finding")
	}
	_, body, _ := admin.get("/findings?assigned=overdue")
	if !strings.Contains(body, "old.example.test") || strings.Contains(body, "new.example.test") || !strings.Contains(body, "target was") {
		t.Error("the overdue filter does not follow the target")
	}
	if _, rep, _ := admin.get("/report"); !strings.Contains(rep, "Time to fix") || !strings.Contains(rep, "1 finding is overdue") {
		t.Error("the report does not show the time to fix")
	}
	_, js, _ := admin.get("/report.json")
	var out struct {
		Fix []FixStat `json:"time_to_fix"`
	}
	if err := json.Unmarshal([]byte(js), &out); err != nil || len(out.Fix) != 1 || out.Fix[0].Overdue != 1 || out.Fix[0].TargetDays != 30 {
		t.Errorf("json: %v %+v", err, out)
	}
	if c, pdf, _ := admin.get("/report.pdf"); c != 200 || !strings.HasPrefix(pdf, "%PDF") {
		t.Errorf("pdf: %d", c)
	}
	// a due date in the future clears the overdue mark
	fs, _ := e.store.ListFindings("", "open")
	for _, f := range fs {
		if f.Key == "old" {
			if err := e.store.AssignFinding(f.ID, "", time.Now().UTC().AddDate(0, 0, 5).Format("2006-01-02")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, body, _ := admin.get("/findings?" + url.Values{"assigned": {"overdue"}}.Encode()); strings.Contains(body, "old.example.test") {
		t.Error("a later due date does not win over the target")
	}
}
