package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A new domain is only added once the person adding it confirmed that they may scan it,
// whichever way it is added, and the audit log keeps that they did.
func TestAddingADomainNeedsConfirmation(t *testing.T) {
	e := newWebEnv(t)
	admin := e.browser()
	admin.setup("admin", "correct horse battery")
	const question = "Do you confirm that you have authorisation to carry out this scan?"
	if _, body, _ := admin.get("/"); !strings.Contains(body, `data-confirm="`+question+`" data-confirm-field="authorised"`) {
		t.Error("the add form does not ask the question")
	}
	admin.post("/targets", url.Values{"domain": {"first.test"}, "notes": {"keep me"}, "first_active": {"1"}})
	if ts, _ := e.store.ListTargets(); len(ts) != 0 {
		t.Fatal("a domain was added without confirmation")
	}
	if e.store.TakeActiveOnce("first.test") {
		t.Error("a refused domain left an active-scan request behind")
	}
	if _, body, _ := admin.get("/"); !strings.Contains(body, "confirm that you have authorisation") || !strings.Contains(body, "keep me") {
		t.Error("the refusal should say why and keep what was typed")
	}
	admin.post("/targets", url.Values{"domain": {"first.test"}, "authorised": {"1"}})
	if _, err := e.store.GetTargetByDomain("first.test"); err != nil {
		t.Fatal("a confirmed domain was not added")
	}
	if _, au, _ := admin.get("/audit"); !strings.Contains(au, authorisedNote) {
		t.Error("the confirmation is not in the audit log")
	}
	// a suggested domain is a new domain too
	admin.post("/targets/1/suggestions/accept", url.Values{"domain": {"sister.test"}})
	if ts, _ := e.store.ListTargets(); len(ts) != 1 {
		t.Error("a suggested domain was added without confirmation")
	}
}

func TestAssignFindings(t *testing.T) {
	e := newWebEnv(t)
	e.addTarget("example.test", "")
	id := insertFinding(t, e, "k1", "exposed-service", "a.example.test", "SSH", "Shodan")
	insertFinding(t, e, "k2", "exposed-service", "b.example.test", "SSH", "Shodan")
	admin := e.browser()
	admin.setup("admin", "correct horse battery")
	ana, vic := e.signedIn("ana", RoleAnalyst), e.signedIn("vic", RoleViewer)
	path := fmt.Sprintf("/findings/%d/assign", id)
	past := time.Now().UTC().AddDate(0, 0, -2).Format("2006-01-02")

	if c, _, _ := vic.post(path, url.Values{"assignee": {"vic"}}); c != 403 {
		t.Errorf("viewer assigned a finding: %d", c)
	}
	for _, bad := range []url.Values{{"assignee": {"nobody-here"}}, {"assignee": {"ana"}, "due": {"soon"}}} {
		ana.post(path, bad)
		if f := findingByID(t, e, id); f.Assignee != "" || f.Due != "" {
			t.Fatalf("%v accepted: %+v", bad, f)
		}
	}
	ana.post(path, url.Values{"assignee": {"ANA"}, "due": {past}})
	if f := findingByID(t, e, id); f.Assignee != "ana" || f.Due != past || !f.Overdue() {
		t.Fatalf("not assigned: %+v", f)
	}
	if _, body, _ := ana.get(fmt.Sprintf("/findings/%d/evidence", id)); !strings.Contains(body, "Overdue") {
		t.Error("the evidence page does not say who is fixing it")
	}
	for q, want := range map[string][2]bool{"me": {true, false}, "none": {false, true}, "overdue": {true, false}, "junk": {true, true}} {
		_, body, _ := ana.get("/findings?assigned=" + q)
		for i, h := range []string{"a.example.test", "b.example.test"} {
			if strings.Contains(body, `<div class="mono">`+h) != want[i] {
				t.Errorf("filter %s: %s shown = %v", q, h, !want[i])
			}
		}
	}
	if _, au, _ := admin.get("/audit"); !strings.Contains(au, "finding.assign") {
		t.Error("the assignment is not audited")
	}

	// found again after being resolved: still theirs, but the old deadline is gone
	if _, err := e.store.db.Exec(`UPDATE findings SET status='resolved' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if err := e.store.AssignFinding(id, "admin", ""); err == nil {
		t.Error("a resolved finding was assigned")
	}
	tx, err := e.store.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.UpsertFinding("example.test", "k1", "exposed-service", "high", "a.example.test", "SSH", "Shodan", nowUTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if f := findingByID(t, e, id); f.Status != "open" || f.Assignee != "ana" || f.Due != "" {
		t.Errorf("after coming back: %+v", f)
	}
	// a deleted account's work does not pass to a later account of the same name
	us, _ := e.store.ListUsers()
	for _, u := range us {
		if u.Username == "ana" {
			if err := e.store.DeleteUser(u.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if f := findingByID(t, e, id); f.Assignee != "" {
		t.Errorf("still assigned to a deleted account: %q", f.Assignee)
	}
}

func TestAPIChanges(t *testing.T) {
	e := newWebEnv(t)
	admin := e.browser()
	admin.setup("admin", "correct horse battery")
	at := makeToken(t, e, admin, "ci", RoleAdmin, "")
	nt := makeToken(t, e, e.signedIn("ana", RoleAnalyst), "triage", RoleAnalyst, "")
	vt := makeToken(t, e, e.signedIn("vic", RoleViewer), "ro", RoleViewer, "")
	const T, F = "/api/v1/targets", "/api/v1/findings/"
	ok := `{"domain":"Example.test","expected_asns":[64500],"org_keywords":["ACME"],"interval_minutes":60,"authorised":true}`

	for _, c := range []struct {
		name, method, path, tok, body string
		want                          int
	}{
		{"analyst adds", "POST", T, nt, ok, 403},
		{"no token", "POST", T, "", ok, 401},
		{"not JSON", "POST", T, at, `domain=example.test`, 400},
		{"unknown field", "POST", T, at, `{"domain":"example.test","authorised":true,"active":true}`, 400},
		{"two objects", "POST", T, at, ok + ok, 400},
		{"not confirmed", "POST", T, at, `{"domain":"example.test"}`, 400},
		{"bad domain", "POST", T, at, `{"domain":"not a domain","authorised":true}`, 400},
		{"bad ASN", "POST", T, at, `{"domain":"example.test","expected_asns":[-1],"authorised":true}`, 400},
		{"added", "POST", T, at, ok, 201},
		{"added twice", "POST", T, at, ok, 409},
		{"analyst deletes", "DELETE", T + "/example.test", nt, "", 403},
		{"delete unknown", "DELETE", T + "/other.test", at, "", 404},
	} {
		if got, b := apiDo(t, e, c.method, c.path, c.tok, c.body); got != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, got, b, c.want)
		}
	}
	tg, err := e.store.GetTargetByDomain("example.test")
	if err != nil || len(tg.ExpectedASNs) != 1 || tg.IntervalMinutes != 60 || len(tg.ExpectedOrgKeywords) != 1 {
		t.Fatalf("stored target: %+v %v", tg, err)
	}

	id := insertFinding(t, e, "k1", "exposed-service", "a.example.test", "SSH", "Shodan")
	p := F + fmt.Sprint(id)
	for _, c := range []struct {
		name, tok, path, body string
		want                  int
		status                string
	}{
		{"viewer", vt, p, `{"action":"assign","assignee":"ana"}`, 403, ""},
		{"unknown finding", nt, F + "999", `{"action":"assign"}`, 404, ""},
		{"unknown action", nt, p, `{"action":"delete"}`, 400, ""},
		{"no reason", nt, p, `{"action":"accept"}`, 400, ""},
		{"reopen an open one", nt, p, `{"action":"reopen"}`, 409, ""},
		{"unknown person", nt, p, `{"action":"assign","assignee":"zed"}`, 400, ""},
		{"assign", nt, p, `{"action":"assign","assignee":"ana","due":"2031-01-31"}`, 200, "open"},
		{"accept", nt, p, `{"action":"accept","reason":"known and planned"}`, 200, "ack"},
		{"reopen", nt, p, `{"action":"reopen"}`, 200, "open"},
	} {
		got, b := apiDo(t, e, "POST", c.path, c.tok, c.body)
		if got != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, got, b, c.want)
			continue
		}
		if c.status != "" {
			var f apiFinding
			if err := json.Unmarshal([]byte(b), &f); err != nil || f.Status != c.status || f.Assignee != "ana" || f.Due != "2031-01-31" {
				t.Errorf("%s: %s %v", c.name, b, err)
			}
		}
	}
	if got, b := apiDo(t, e, "DELETE", T+"/example.test", at, ""); got != 204 {
		t.Errorf("delete: %d %s", got, b)
	}
	if fs, _ := e.store.ListFindings("", ""); len(fs) != 0 {
		t.Error("findings of a deleted domain remain")
	}
	_, au, _ := admin.get("/audit")
	for _, want := range []string{authorisedNote + "; token ci", "finding.assign", "finding.accept", "finding.reopen", "target.delete", "token triage"} {
		if !strings.Contains(au, want) {
			t.Errorf("audit log lacks %q", want)
		}
	}
}

// The API's request bodies come from outside: whatever they hold must be refused or give a valid target.
func FuzzAPIBodies(f *testing.F) {
	f.Add(`{"domain":"example.test","expected_asns":[64500],"org_keywords":["A"],"ignore_patterns":["^x$"],"interval_minutes":60,"notes":"n","authorised":true}`)
	f.Add(`{"action":"assign","assignee":"ana","due":"2031-01-31"}`)
	f.Add(`{"domain":"a.b"}{}`)
	f.Fuzz(func(t *testing.T, body string) {
		var tr apiTriageIn
		_ = decodeAPI(strings.NewReader(body), &tr)
		var in apiTargetIn
		if decodeAPI(strings.NewReader(body), &in) != nil {
			return
		}
		tg, err := in.target()
		if err != nil {
			return
		}
		if tg.Domain != strings.ToLower(tg.Domain) || strings.ContainsAny(tg.Domain, " /\\:@\t\r\n") || looksLikeIP(tg.Domain) {
			t.Fatalf("unsafe domain accepted: %q", tg.Domain)
		}
	})
}
