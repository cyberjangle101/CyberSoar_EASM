package main

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// A new installation starts protected and with every check that needs no key; an installation
// that is upgraded keeps doing exactly what it did, whether or not its settings were ever saved.
func TestFactoryDefaults(t *testing.T) {
	d := DefaultSettings()
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	for name, on := range map[string]bool{"active checks": d.ActiveChecks, "SNMP": d.ActiveSNMP, "look-alikes": d.LookalikeEnabled, "look-alike visits": d.LookalikeProbe,
		"dependency confusion": d.DependencyConfusion, "blocklists": d.DNSBLEnabled, "reverse IP": d.ReverseIPEnabled, "archived files": d.ArchiveExposureEnabled,
		"Wayback": d.WaybackEnabled, "RapidDNS": d.RapidDNSEnabled, "Hudson Rock": d.HudsonRockEnabled, "two-factor": d.Require2FA} {
		if !on {
			t.Errorf("%s is off on a new installation", name)
		}
	}
	for name, on := range map[string]bool{"MCP": d.MCPEnabled, "other people's addresses": d.ActiveForeign, "OpenPhish (non-commercial)": d.OpenPhishEnabled,
		"screenshots": d.Screenshots, "Shodan": d.ShodanEnabled, "HIBP": d.HIBPEnabled, "unverified mail TLS": d.SMTPInsecureSkipVerify} {
		if on {
			t.Errorf("%s is on on a new installation", name)
		}
	}
}

func TestUpgradeKeepsEarlierDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "easm.db")
	reopen := func(old *Store, sql ...string) *Store {
		t.Helper()
		if old != nil {
			for _, q := range sql {
				if _, err := old.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			_ = old.Close()
		}
		s, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	load := func(s *Store) Settings {
		t.Helper()
		st, err := s.LoadSettings()
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	s := reopen(nil)
	if st := load(s); !st.ActiveChecks || !st.Require2FA {
		t.Fatal("a new database does not start with the new defaults")
	}
	// Setting up the first administrator and restarting must not turn a new installation into an old one.
	user := `INSERT INTO users(username,hash,role,created) VALUES('a','x','admin','2026-01-01')`
	if s = reopen(s, user); !load(s).ActiveChecks {
		t.Fatal("a restart after the first set-up changed the settings")
	}
	// An earlier release that never saved its settings: accounts, but no settings row.
	if s = reopen(s, `DELETE FROM meta WHERE k='settings'`); load(s).ActiveChecks || load(s).Require2FA || load(s).LookalikeEnabled || !load(s).MCPEnabled {
		t.Fatalf("the upgrade switched checks on: %+v", load(s))
	}
	// An earlier release whose saved settings lack a field.
	s = reopen(s, `UPDATE meta SET v='{"OrgName":"Acme"}' WHERE k='settings'`)
	defer func() { _ = s.Close() }()
	if st := load(s); st.OrgName != "Acme" || st.ActiveChecks || st.HudsonRockEnabled || !st.CrtShEnabled {
		t.Fatalf("a field missing from saved settings took the new default: %+v", st)
	}
}

func TestSwitchOnEveryKeylessCheck(t *testing.T) {
	auditTen := AuditFilter{Limit: 10}
	e := newWebEnv(t)
	b := e.browser()
	b.setup("admin", "correct horse battery")
	if _, body, _ := b.get("/settings"); !strings.Contains(body, `action="/settings/recommended"`) {
		t.Fatal("an installation with checks off is not offered the button")
	}
	before, _ := e.store.LoadSettings()
	if code, _, _ := b.post("/settings/recommended", url.Values{}); code != 303 {
		t.Fatalf("got %d", code)
	}
	st, _ := e.store.LoadSettings()
	if !st.ActiveChecks || !st.LookalikeEnabled || !st.HudsonRockEnabled || st.ActiveForeign || st.Require2FA != before.Require2FA || st.DNSQPS != before.DNSQPS {
		t.Fatalf("settings after the button: %+v", st)
	}
	if a, _, _ := e.store.ListAudit(auditTen); len(a) == 0 || a[0].Action != "settings.recommended" {
		t.Error("not in the audit trail")
	}
	if _, body, _ := b.get("/settings"); strings.Contains(body, `action="/settings/recommended"`) {
		t.Error("still offered when everything is on")
	}
}

// Creating the first administrator signs them in: that session must not get round two-factor.
func TestSetupSessionNeedsTwoFactor(t *testing.T) {
	e := newWebEnv(t)
	if err := e.store.SaveSettings(DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	tok := b.loginPre("/setup")
	if code, body, _ := b.postRaw("/setup", url.Values{"csrf": {tok}, "code": {b.code()}, "username": {"admin"}, "password": {"correct horse battery"}, "confirm": {"correct horse battery"}}); code != 303 {
		t.Fatalf("setup: %d %.200s", code, body)
	}
	check := func(when string) {
		t.Helper()
		for _, p := range []string{"/", "/settings", "/users"} {
			if code, _, resp := b.get(p); code != 303 || resp.Header.Get("Location") != "/account/2fa" {
				t.Errorf("%s: %s answered %d %q", when, p, code, resp.Header.Get("Location"))
			}
		}
	}
	check("after setup")
	e.web.mu.Lock()
	e.web.sessions = map[string]*Session{} // a restart
	e.web.mu.Unlock()
	check("after a restart")
}
