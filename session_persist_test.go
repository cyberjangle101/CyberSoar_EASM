package main

import (
	"net/url"
	"testing"
)

// forgetSessions clears the in-memory session table, as a restart would.
func forgetSessions(e *webEnv) {
	e.web.mu.Lock()
	e.web.sessions = map[string]*Session{}
	e.web.mu.Unlock()
}

func TestSessionSurvivesRestart(t *testing.T) {
	e := newWebEnv(t)
	b := e.browser()
	b.setup("admin", "correct horse battery")
	if code, _, _ := b.get("/"); code != 200 {
		t.Fatalf("signed in: %d", code)
	}
	forgetSessions(e) // the agent restarts
	if code, _, _ := b.get("/"); code != 200 {
		t.Fatalf("after a restart the session must still work: %d", code)
	}
	// Signing out removes it for good, also across a restart.
	b.post("/logout", nil)
	forgetSessions(e)
	if code, _, r := b.get("/"); code != 303 || loc(r) != "/login" {
		t.Fatalf("a signed-out session must not come back: %d %s", code, loc(r))
	}
}

func TestRestartedSessionChecksTheAccountAgain(t *testing.T) {
	e := newWebEnv(t)
	b := e.browser()
	b.setup("admin", "correct horse battery")
	u, err := e.store.FindUserFold("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetUserDisabled(u.ID, true); err != nil {
		t.Fatal(err)
	}
	forgetSessions(e)
	if code, _, r := b.get("/"); code != 303 || loc(r) != "/login" {
		t.Fatalf("a disabled account's stored session was accepted: %d %s", code, loc(r))
	}
	// Its row is gone too, so re-enabling the account does not revive it.
	var n int
	_ = e.store.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE user_id=?`, u.ID).Scan(&n)
	if n != 0 {
		t.Errorf("the refused session was left in the table: %d", n)
	}
}

func TestSessionTokenIsStoredHashed(t *testing.T) {
	e := newWebEnv(t)
	b := e.browser()
	b.setup("admin", "correct horse battery")
	var hash string
	if err := e.store.db.QueryRow(`SELECT hash FROM sessions`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if len(hash) != 64 {
		t.Fatalf("stored session key is not a sha256 hex: %q", hash)
	}
	u, err := url.Parse(e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie && c.Value == hash {
			t.Fatal("the cookie token itself is stored")
		}
	}
}
