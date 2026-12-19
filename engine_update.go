package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// defaultUpdateEvery is how often the scheduler asks GitHub for a newer release.
const defaultUpdateEvery = 24 * time.Hour

// UpdateState is what the last update check found, for System health and the dashboard.
type UpdateState struct {
	Checked   time.Time
	Latest    *Release
	Available bool   // Latest is newer than the running version
	CanApply  bool   // this build can verify (and so install) it, and is allowed to
	Managed   bool   // the version is set by a container image or package manager, not by the agent
	Err       string // last check failure, if any
}

// managedMode reports whether something outside the agent owns its version (EASM_MANAGED=1, set
// in the container image). The agent then still says when a release is out, but never replaces
// its own program: in a container that change would be lost at the next restart (or fail on a
// read-only file system) and the running version would drift from the image.
func managedMode() bool {
	v := os.Getenv("EASM_MANAGED")
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

// errManaged refuses a self-update in managed mode.
var errManaged = errors.New("this agent's version is managed by its container image (EASM_MANAGED is set): " +
	"update by deploying the new image tag instead of installing over the program")

// updateBoard holds the last check result between scheduler passes.
type updateBoard struct {
	mu    sync.Mutex
	state UpdateState
}

// UpdateState returns the result of the last check.
func (e *Engine) UpdateState() UpdateState {
	e.updates.mu.Lock()
	defer e.updates.mu.Unlock()
	return e.updates.state
}

// CheckForUpdate asks for the newest release now and records the answer.
func (e *Engine) CheckForUpdate(ctx context.Context) UpdateState {
	u := e.updater()
	st := UpdateState{Checked: time.Now(), CanApply: u.CanInstall() && !managedMode(), Managed: managedMode()}
	if r, err := u.Latest(ctx); errors.Is(err, ErrNoRelease) {
		e.log.Info("update check: no release published yet")
	} else if err != nil {
		st.Err = err.Error()
		e.log.Warn("update check failed", "err", err)
	} else {
		st.Latest, st.Available = r, u.IsNewer(r)
		if st.Available {
			e.log.Info("a newer version is available", "running", u.Current, "latest", r.Version, "notes", r.URL)
		}
	}
	e.updates.mu.Lock()
	e.updates.state = st
	e.updates.mu.Unlock()
	return st
}

// maybeUpdateCheck runs the daily check in the background when Settings allow it.
func (e *Engine) maybeUpdateCheck(ctx context.Context) {
	if e.updateEvery <= 0 || time.Since(e.lastUpdate) < e.updateEvery {
		return
	}
	st, err := e.store.LoadSettings()
	if err != nil || !st.UpdateCheck {
		return
	}
	if !e.updChecking.CompareAndSwap(false, true) {
		return
	}
	e.lastUpdate = time.Now()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.updChecking.Store(false)
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		found := e.CheckForUpdate(cctx)
		cancel()
		if found.Available && found.CanApply && st.UpdateAutoInstall {
			ictx, icancel := context.WithTimeout(ctx, 30*time.Minute)
			defer icancel()
			e.autoInstall(ictx, found.Latest)
		}
	}()
}

// autoInstall installs a release the check found, after a backup, and records the
// outcome. It never restarts the agent: the new version runs from the next start
// (the old file is kept for -rollback).
func (e *Engine) autoInstall(ctx context.Context, rel *Release) {
	if err := e.applyUpdate(ctx, rel); err != nil {
		e.log.Warn("automatic update failed; the running version is unchanged", "version", rel.Version, "err", err)
		_ = e.store.Audit("system", "", "update.auto.failed", rel.Version, err.Error(), "")
		return
	}
	e.log.Info("update installed automatically; it runs from the next start", "version", rel.Version)
	_ = e.store.Audit("system", "", "update.auto", rel.Version, "installed; it runs from the next start", "")
}

// applyUpdate downloads, verifies and installs rel over the running program file.
func (e *Engine) applyUpdate(ctx context.Context, rel *Release) error {
	if managedMode() {
		return errManaged
	}
	exeFn := e.exePath
	if exeFn == nil {
		exeFn = os.Executable
	}
	exe, err := exeFn()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return err
	}
	u := e.updater()
	if !u.CanInstall() {
		return ErrNoVerificationKey
	}
	// A backup first: the new version may upgrade the database on its first start.
	if e.vault != nil && e.dataDir != "" {
		if _, err := e.BackupNow(e.store.LoadBackupConfig(e.dataDir), "before update to "+rel.Version); err != nil {
			return fmt.Errorf("the backup before updating failed, so nothing was changed: %w", err)
		}
	}
	file, err := u.Fetch(ctx, rel, filepath.Dir(exe))
	if err != nil {
		return err
	}
	if err := ReplaceExecutable(exe, file); err != nil {
		_ = os.Remove(file)
		return err
	}
	return nil
}

// updater is the release source; tests replace it through newUpdater.
func (e *Engine) updater() *Updater {
	if e.newUpdater != nil {
		return e.newUpdater()
	}
	return NewUpdater()
}
