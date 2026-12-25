package main

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readZip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		out[f.Name], _ = io.ReadAll(rc)
		_ = rc.Close()
	}
	return out
}

func TestSnapshotErrorDoesNotExposeKey(t *testing.T) {
	h := newHarness(t)
	dest := filepath.Join(t.TempDir(), "missing", "snapshot.db")
	err := h.store.snapshotDB(dest, h.vault.DBKey())
	if err == nil {
		t.Fatal("snapshot into a missing folder succeeded")
	}
	hexKey := hex.EncodeToString(h.vault.DBKey())
	if strings.Contains(err.Error(), hexKey) || strings.Contains(strings.ToLower(err.Error()), "hexkey") {
		t.Fatalf("snapshot error exposes the database key: %v", err)
	}
}

func TestBackupRoundTrip(t *testing.T) {
	h := newHarness(t)
	h.addTarget("alpha.test", "AS64500")
	h.addTarget("beta.test", "")
	st := DefaultSettings()
	st.DNSResolvers = []string{h.dns.addr}
	st.IntervalMinutes = 123
	h.saveSettings(st)

	var buf bytes.Buffer
	m, err := WriteBackup(h.store, h.vault, h.dir, false, &buf, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	if m.KeyIncluded || files["easm.key"] != nil {
		t.Fatal("the key must not be in a backup unless asked for")
	}
	db := files["easm.db"]
	if len(db) == 0 || bytes.HasPrefix(db, sqliteMagic) || bytes.Contains(db, []byte("alpha.test")) {
		t.Fatal("the database inside the backup must stay encrypted")
	}
	if !strings.Contains(string(files[manifestName]), m.DBSHA256) {
		t.Error("manifest does not carry the checksum")
	}

	// restore into an empty folder together with the key, then read the data back
	dst := t.TempDir()
	zp := filepath.Join(t.TempDir(), "b.zip")
	_ = os.WriteFile(zp, buf.Bytes(), 0o600)
	done, err := RestoreBackup(zp, dst, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(done, "|"), "NOTE: this backup does not contain easm.key") {
		t.Errorf("the missing key must be pointed out: %v", done)
	}
	key, _ := os.ReadFile(filepath.Join(h.dir, "easm.key"))
	_ = os.WriteFile(filepath.Join(dst, "easm.key"), key, 0o600)
	if err := VerifyRestored(dst, nil); err != nil {
		t.Fatal(err)
	}
	v, _ := OpenVault(filepath.Join(dst, "easm.key"))
	rs, err := OpenEncryptedStore(filepath.Join(dst, "easm.db"), v.DBKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	ts, _ := rs.ListTargets()
	if len(ts) != 2 {
		t.Errorf("restored %d targets, want 2", len(ts))
	}
	if got, _ := rs.LoadSettings(); got.IntervalMinutes != 123 {
		t.Errorf("settings not restored: %d", got.IntervalMinutes)
	}
}

func TestBackupKeyOnlyWhenProtected(t *testing.T) {
	h := newHarness(t)
	var buf bytes.Buffer
	if _, err := WriteBackup(h.store, h.vault, h.dir, true, &buf, time.Now()); err == nil || !strings.Contains(err.Error(), "not protected by a passphrase") {
		t.Fatalf("an unprotected key must be refused, got %v", err)
	}
	if err := ProtectKeyFile(filepath.Join(h.dir, "easm.key"), "a long enough passphrase"); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	m, err := WriteBackup(h.store, h.vault, h.dir, true, &buf, time.Now())
	if err != nil || !m.KeyIncluded {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	if !bytes.HasPrefix(files["easm.key"], []byte(wrappedMagic)) {
		t.Error("the key in the backup must be the passphrase-locked form")
	}
	// full restore from a single file, with the passphrase
	zp := filepath.Join(t.TempDir(), "b.zip")
	_ = os.WriteFile(zp, buf.Bytes(), 0o600)
	dst := t.TempDir()
	if _, err := RestoreBackup(zp, dst, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRestored(dst, func() (string, error) { return "a long enough passphrase", nil }); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRestored(dst, func() (string, error) { return "the wrong passphrase!", nil }); err == nil {
		t.Error("a wrong passphrase must not verify")
	}
}

func TestRestoreSafety(t *testing.T) {
	h := newHarness(t)
	var buf bytes.Buffer
	if _, err := WriteBackup(h.store, h.vault, h.dir, false, &buf, time.Now()); err != nil {
		t.Fatal(err)
	}
	zp := filepath.Join(t.TempDir(), "b.zip")
	_ = os.WriteFile(zp, buf.Bytes(), 0o600)

	dst := t.TempDir()
	_ = os.WriteFile(filepath.Join(dst, "easm.db"), []byte("existing"), 0o600)
	if _, err := RestoreBackup(zp, dst, false, time.Now()); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("must not overwrite without -force: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "easm.db")); string(b) != "existing" {
		t.Fatal("the existing database was touched")
	}
	if _, err := RestoreBackup(zp, dst, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(filepath.Join(dst, "easm.db.before-restore-*"))
	if len(kept) != 1 {
		t.Errorf("the previous database must be kept aside, found %v", kept)
	}

	// a corrupted backup is rejected before anything is changed
	bad := append([]byte(nil), buf.Bytes()...)
	files := readZip(t, bad)
	var tam bytes.Buffer
	zw := zip.NewWriter(&tam)
	for n, c := range files {
		if n == "easm.db" {
			c = append([]byte(nil), c...)
			c[len(c)/2] ^= 0xff
		}
		w, _ := zw.Create(n)
		_, _ = w.Write(c)
	}
	_ = zw.Close()
	tp := filepath.Join(t.TempDir(), "tampered.zip")
	_ = os.WriteFile(tp, tam.Bytes(), 0o600)
	fresh := t.TempDir()
	if _, err := RestoreBackup(tp, fresh, false, time.Now()); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a tampered backup must be rejected: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fresh, "easm.db")); err == nil {
		t.Error("nothing may be written for a rejected backup")
	}
	// not a backup at all
	np := filepath.Join(t.TempDir(), "x.zip")
	_ = os.WriteFile(np, []byte("hello"), 0o600)
	if _, err := RestoreBackup(np, t.TempDir(), false, time.Now()); err == nil {
		t.Error("garbage accepted")
	}
}

func TestRestoreKeepsExistingCustomCertAndChecksSizes(t *testing.T) {
	h := newHarness(t)
	// a backup that also carries an uploaded certificate pair
	if err := os.WriteFile(filepath.Join(h.dir, customCertFile), []byte("-----BEGIN CERTIFICATE-----\nfake chain\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, customKeyFile), []byte("sealed-key-blob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := WriteBackup(h.store, h.vault, h.dir, false, &buf, time.Now()); err != nil {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	if files[customCertFile] == nil || files[customKeyFile] == nil {
		t.Fatal("certificate pair missing from the backup")
	}
	zp := filepath.Join(t.TempDir(), "b.zip")
	_ = os.WriteFile(zp, buf.Bytes(), 0o600)

	// an existing pair is kept unless the operator passes -force
	dst := t.TempDir()
	_ = os.WriteFile(filepath.Join(dst, customCertFile), []byte("current cert"), 0o600)
	_ = os.WriteFile(filepath.Join(dst, customKeyFile), []byte("current sealed key"), 0o600)
	done, err := RestoreBackup(zp, dst, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, customCertFile)); string(b) != "current cert" {
		t.Error("existing certificate was clobbered without -force")
	}
	if !strings.Contains(strings.Join(done, "|"), "kept the existing uploaded certificate") {
		t.Errorf("preservation not reported: %v", done)
	}

	// with -force the old pair is kept aside and the backup's pair is restored
	if _, err := RestoreBackup(zp, dst, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, customCertFile)); !bytes.Contains(b, []byte("BEGIN CERTIFICATE")) {
		t.Error("backup certificate not restored with -force")
	}
	kept, _ := filepath.Glob(filepath.Join(dst, customCertFile+".before-restore-*"))
	if len(kept) != 1 {
		t.Errorf("previous certificate not kept aside: %v", kept)
	}

	// a manifest whose recorded snapshot size does not match the member is refused
	var mm BackupManifest
	if err := json.Unmarshal(files[manifestName], &mm); err != nil {
		t.Fatal(err)
	}
	mm.DBBytes++
	var lie bytes.Buffer
	zw := zip.NewWriter(&lie)
	w, _ := zw.Create(manifestName)
	mj, _ := json.Marshal(mm)
	_, _ = w.Write(mj)
	w, _ = zw.Create("easm.db")
	_, _ = w.Write(files["easm.db"])
	_ = zw.Close()
	tp := filepath.Join(t.TempDir(), "lie.zip")
	_ = os.WriteFile(tp, lie.Bytes(), 0o600)
	if _, err := RestoreBackup(tp, t.TempDir(), false, time.Now()); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a lying snapshot size was accepted: %v", err)
	}

	// an oversized certificate member is refused before it is written
	var big bytes.Buffer
	zw = zip.NewWriter(&big)
	w, _ = zw.Create(manifestName)
	_, _ = w.Write(files[manifestName])
	w, _ = zw.Create("easm.db")
	_, _ = w.Write(files["easm.db"])
	w, _ = zw.Create(customCertFile)
	blob := bytes.Repeat([]byte("x"), maxRestoreExtra+1)
	_, _ = w.Write(blob)
	_ = zw.Close()
	bp := filepath.Join(t.TempDir(), "big.zip")
	_ = os.WriteFile(bp, big.Bytes(), 0o600)
	fresh := t.TempDir()
	if _, err := RestoreBackup(bp, fresh, false, time.Now()); err == nil || !strings.Contains(err.Error(), "larger than expected") {
		t.Fatalf("an oversized member was accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fresh, customCertFile)); err == nil {
		t.Error("the oversized member was written despite being refused")
	}
}

func TestBackupFileReadsBackCorrectly(t *testing.T) {
	h := newHarness(t)
	h.addTarget("alpha.test", "")
	dir := t.TempDir()
	path, _, err := WriteBackupFile(h.store, h.vault, h.dir, dir, false, 3, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyBackupArchive(path); err != nil {
		t.Fatalf("a freshly written backup must verify: %v", err)
	}
	// A tampered snapshot must be caught by the read-back check.
	var buf bytes.Buffer
	if _, err := WriteBackup(h.store, h.vault, h.dir, false, &buf, time.Now()); err != nil {
		t.Fatal(err)
	}
	files := readZip(t, buf.Bytes())
	files["easm.db"][len(files["easm.db"])/2] ^= 0xff
	var tam bytes.Buffer
	zw := zip.NewWriter(&tam)
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write(c)
	}
	_ = zw.Close()
	tp := filepath.Join(t.TempDir(), "tampered.zip")
	_ = os.WriteFile(tp, tam.Bytes(), 0o600)
	if err := verifyBackupArchive(tp); err == nil {
		t.Fatal("a tampered backup passed the read-back check")
	}
	if err := verifyBackupArchive(filepath.Join(t.TempDir(), "missing.zip")); err == nil {
		t.Fatal("a missing file passed the read-back check")
	}
}

func TestBackupRetentionTouchesOnlyBackups(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "easm-backup-old.txt"), []byte("mine too"), 0o600)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, _, err := WriteBackupFile(h.store, h.vault, h.dir, dir, false, 3, base.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	got := ListBackups(dir)
	if len(got) != 3 || got[0].Name != BackupFileName(base.Add(4*time.Hour)) {
		t.Fatalf("expected the 3 newest, got %+v", got)
	}
	for _, keep := range []string{"notes.txt", "easm-backup-old.txt"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("retention deleted %s", keep)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.partial")); len(left) != 0 {
		t.Error("partial files left behind")
	}
}

func TestScheduledBackupRuns(t *testing.T) {
	h := newHarness(t)
	h.eng.dataDir = h.dir
	dir := filepath.Join(t.TempDir(), "bk")
	if err := h.store.SaveBackupConfig(BackupConfig{Enabled: true, Dir: dir, EveryHours: 24, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	h.eng.maybeBackup()
	deadline := time.Now().Add(10 * time.Second)
	for len(ListBackups(dir)) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if len(ListBackups(dir)) != 1 {
		t.Fatal("the scheduled backup did not run")
	}
	for h.eng.backing.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// not due again for 24 hours
	h.eng.lastBkTry = time.Time{}
	h.eng.maybeBackup()
	time.Sleep(200 * time.Millisecond)
	if n := len(ListBackups(dir)); n != 1 {
		t.Errorf("ran again too soon: %d backups", n)
	}
	if c := h.store.LoadBackupConfig(h.dir); !strings.HasPrefix(c.LastResult, "ok") {
		t.Errorf("result not recorded: %q", c.LastResult)
	}
	// invalid settings are refused
	for _, bad := range []BackupConfig{{EveryHours: 0, Keep: 3}, {EveryHours: 5, Keep: 0}, {EveryHours: 5, Keep: 3, Dir: "relative/dir"}} {
		if err := h.store.SaveBackupConfig(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestBackupDownloadFromSettings(t *testing.T) {
	e := newWebEnv(t)
	e.eng.dataDir = e.dir
	b := e.browser()
	b.setup("admin", "correct horse battery")
	_, body, _ := b.get("/settings")
	if !strings.Contains(body, "Download a backup") || !strings.Contains(body, "Scheduled backups") {
		t.Fatal("backup card missing")
	}
	code, zbody, resp := b.post("/settings/backup/download", url.Values{})
	if code != 200 || resp.Header.Get("Content-Type") != "application/zip" || !strings.Contains(resp.Header.Get("Content-Disposition"), "easm-backup-") {
		t.Fatalf("download: %d %v", code, resp.Header)
	}
	files := readZip(t, []byte(zbody))
	if files["easm.db"] == nil || files["easm.key"] != nil {
		t.Error("unexpected archive contents")
	}
	// The browser has the whole file a moment before the handler returns and cleans up.
	left := []string{""}
	for end := time.Now().Add(5 * time.Second); len(left) != 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		left, _ = filepath.Glob(filepath.Join(e.dir, ".download-*"))
	}
	if len(left) != 0 {
		t.Error("temporary download file left behind")
	}
	// asking for the key while it is unprotected is refused with an explanation
	b.post("/settings/backup/download", url.Values{"include_key": {"1"}})
	_, body, _ = b.get("/settings")
	if !strings.Contains(body, "not protected by a passphrase") {
		t.Error("refusal not explained")
	}
	if _, au, _ := b.get("/audit"); !strings.Contains(au, "backup.download") {
		t.Error("download not audited")
	}
}

func TestBackupSettingsAndBackupNow(t *testing.T) {
	e := newWebEnv(t)
	e.eng.dataDir = e.dir
	b := e.browser()
	b.setup("admin", "correct horse battery")
	b.get("/settings") // picks up the form token
	dir := t.TempDir()
	form := func() url.Values { // a new one each time: post adds the sender's token to it
		return url.Values{"enabled": {"1"}, "dir": {dir}, "every_hours": {"12"}, "keep": {"3"}}
	}

	an := e.signedIn("ann", RoleAnalyst)
	an.get("/account") // with a valid form token, so only the role can refuse it
	for _, p := range []string{"/settings/backup", "/settings/backup/now"} {
		if c, body, _ := an.post(p, form()); c != 403 || strings.Contains(body, "CSRF") {
			t.Errorf("an analyst reached %s, or was refused for another reason: %d\n%s", p, c, body)
		}
	}
	if c, body, _ := b.post("/settings/backup", form()); c != 303 {
		t.Fatalf("save: %d %s", c, body)
	}
	if got := e.store.LoadBackupConfig(e.dir); !got.Enabled || got.Dir != dir || got.EveryHours != 12 || got.Keep != 3 || got.IncludeKey {
		t.Errorf("saved: %+v", got)
	}
	// the key goes along only when a passphrase protects it
	b.post("/settings/backup", url.Values{"dir": {dir}, "every_hours": {"12"}, "keep": {"3"}, "include_key": {"1"}})
	if e.store.LoadBackupConfig(e.dir).IncludeKey {
		t.Error("an unprotected key was allowed into backups")
	}
	b.post("/settings/backup/now", url.Values{})
	if l := ListBackups(dir); len(l) != 1 {
		t.Errorf("backups written: %d", len(l))
	}
	_, au, _ := b.get("/audit")
	for _, a := range []string{"backup.settings", "backup.now"} {
		if !strings.Contains(au, a) {
			t.Errorf("%s not audited", a)
		}
	}
}
