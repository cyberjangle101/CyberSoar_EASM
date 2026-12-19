package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// autoUpdateEnv prepares an agent with a fake release source and a temp program file.
func autoUpdateEnv(t *testing.T) (*harness, *fakeReleases, string) {
	t.Helper()
	h := newHarness(t)
	f := newFakeReleases(t)
	h.eng.newUpdater = func() *Updater { return f.updater("1.8.0") }
	h.eng.updateEvery = time.Hour
	h.eng.lastUpdate = time.Time{}
	h.eng.dataDir = h.dir
	exe := filepath.Join(t.TempDir(), "easm-agent.exe")
	if err := os.WriteFile(exe, []byte("running 1.8.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.eng.exePath = func() (string, error) { return exe, nil }
	f.publish("v1.9.0", map[string][]byte{winAsset: []byte("signed v1.9.0")}, true)
	return h, f, exe
}

func TestAutoInstallUpdate(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		h, _, exe := autoUpdateEnv(t)
		st := DefaultSettings()
		st.DNSResolvers = []string{h.dns.addr}
		st.UpdateAutoInstall = true
		h.saveSettings(st)
		h.eng.maybeUpdateCheck(testCtx(t))
		h.eng.wg.Wait()
		if b, _ := os.ReadFile(exe); string(b) != "signed v1.9.0" {
			t.Fatalf("program not replaced: %q", b)
		}
		if b, _ := os.ReadFile(exe + ".old"); string(b) != "running 1.8.0" {
			t.Errorf("the old version must be kept for rollback: %q", b)
		}
		var n int
		_ = h.store.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='update.auto'`).Scan(&n)
		if n == 0 {
			t.Error("the automatic update is not in the audit trail")
		}
	})
	t.Run("off", func(t *testing.T) {
		h, _, exe := autoUpdateEnv(t)
		st := DefaultSettings()
		st.DNSResolvers = []string{h.dns.addr}
		h.saveSettings(st)
		h.eng.maybeUpdateCheck(testCtx(t))
		h.eng.wg.Wait()
		if b, _ := os.ReadFile(exe); string(b) != "running 1.8.0" {
			t.Fatalf("the program was replaced although the setting is off: %q", b)
		}
	})
}
