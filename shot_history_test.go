package main

import (
	"strconv"
	"testing"
)

func TestMoreSpecificDomain(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"sub.example.test", "example.test", true},
		{"a.b.example.test", "example.test", true},
		{"Example.Test.", "example.test", false}, // the same domain, not more specific
		{"example.test", "sub.example.test", false},
		{"notexample.test", "example.test", false}, // a suffix, but not a sub-domain
		{"sub.example.test", "", false},
	} {
		if got := moreSpecificDomain(c.a, c.b); got != c.want {
			t.Errorf("moreSpecificDomain(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// The same issue seen from a parent and a child domain is one finding, owned by
// the most specific domain, so deleting the parent keeps it.
func TestNestedDomainFindingStaysWithTheChild(t *testing.T) {
	h := newHarness(t)
	now := nowUTC()
	tx, err := h.store.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"example.test", "sub.example.test", "example.test"} {
		if _, err := tx.UpsertFinding(root, "svc::web", "exposed-service", "high", "www.sub.example.test", "open", "src", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var root string
	if err := h.store.db.QueryRow(`SELECT root FROM findings WHERE key='svc::web'`).Scan(&root); err != nil {
		t.Fatal(err)
	}
	if root != "sub.example.test" {
		t.Errorf("root = %q; the parent must not take the finding back", root)
	}
}

func TestShotHistoryKeepsPreviousShots(t *testing.T) {
	h := newHarness(t)
	tx, err := h.store.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < shotHistoryKeep+3; i++ {
		if err := tx.PutShot("www.example.test", 443, []byte{byte(i)}, "2026-01-0"+strconv.Itoa(i+1)+"T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// The current shot is the last one; the history holds the ones it replaced.
	png, _, ok := h.store.GetShot("www.example.test", 443)
	if !ok || png[0] != byte(shotHistoryKeep+2) {
		t.Fatalf("current shot: %v %v", png, ok)
	}
	hist := h.store.GetShotHistory("www.example.test", 443)
	if len(hist) != shotHistoryKeep {
		t.Fatalf("history length = %d, want %d", len(hist), shotHistoryKeep)
	}
	old, taken, ok := h.store.GetArchivedShot(hist[0].ID)
	if !ok || old[0] != byte(shotHistoryKeep+1) || taken != hist[0].Taken {
		t.Fatalf("newest history entry should be the shot replaced last: %v %v %q", old, ok, taken)
	}
	if _, _, ok := h.store.GetArchivedShot(99999); ok {
		t.Error("an unknown id returned a shot")
	}
}

func TestDeleteTargetRemovesShotHistory(t *testing.T) {
	e := newWebEnv(t)
	tg := e.addTarget("hist.test", "")
	for _, q := range []string{
		`INSERT INTO web_services(host,port,root,scheme,first_seen,last_seen) VALUES('www.hist.test',443,'hist.test','https','x','x')`,
		`INSERT INTO web_shots(host,port,taken,png) VALUES('www.hist.test',443,'x',x'00')`,
		`INSERT INTO web_shot_history(host,port,taken,png) VALUES('www.hist.test',443,'x',x'00')`,
	} {
		if _, err := e.store.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.DeleteTarget(tg.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.store.db.QueryRow(`SELECT COUNT(*) FROM web_shot_history`).Scan(&n)
	if n != 0 {
		t.Errorf("shot history left behind after deleting the domain: %d", n)
	}
}
