package main

// Managed local model: instead of asking the user to install a model server, the
// agent fetches a pinned llama.cpp server build from its own signed release and a
// pinned GGUF model, starts it on loopback, and keeps it running for later questions.
// Nothing is installed system-wide: both files live in the data folder and go away
// with it. The model server is fed the same minimal environment as the screenshot
// browser, so the vault passphrase and connector credentials are never inherited.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The pinned managed assets. The runtime is an extra asset of our own signed
// release (packaged by release.yml from the pinned llama.cpp build); the model is
// a pinned GGUF file, checked against its SHA-256 after download.
var (
	managedModelURL = "https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
	managedModelSHA = "1adf0b11065d8ad2e8123ea110d1ec956dab4ab038eab665614adba04b6c3370"
	managedModelTag = "qwen2.5-1.5b-instruct" // model name reported to the chat API
)

const (
	managedRuntimePrefix = "easm-llm-" // + GOOS-GOARCH + ".zip", an asset of our release
	managedPort          = 11435
	managedModelFile     = "model.gguf"
	managedRuntimeLimit  = 512 << 20
	managedModelLimit    = 8 << 30
	managedCtxTokens     = 4096

	managedDirName = "llm"
)

// managedServerName is the runtime's file name inside the data folder.
func managedServerName() string {
	if runtime.GOOS == "windows" {
		return "llama-server.exe"
	}
	return "llama-server"
}

// managedRuntimeAsset is the release asset that holds this platform's runtime.
func managedRuntimeAsset() string {
	return managedRuntimePrefix + runtime.GOOS + "-" + runtime.GOARCH + ".zip"
}

// localLLM manages the child process of the managed model server.
type localLLM struct {
	mu   sync.Mutex
	cmd  *exec.Cmd
	port int // 0 = managedPort

	// Replaced in tests: build the command, and provide the runtime and model files.
	command func(dir, server, model string, port int) *exec.Cmd
	fetch   func(ctx context.Context, e *Engine) (server, model string, err error)
}

// managedPortOf is the loopback port the managed server listens on.
func (l *localLLM) managedPortOf() int {
	if l.port != 0 {
		return l.port
	}
	return managedPort
}

// ensureManagedLLM makes sure the local model server runs and returns a client for it.
func (e *Engine) ensureManagedLLM(ctx context.Context) (*aiClient, error) {
	l := &e.llm
	l.mu.Lock()
	defer l.mu.Unlock()
	port := l.managedPortOf()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	if llmHealthy(ctx, base) {
		return managedClient(base), nil
	}
	l.stopLocked()
	server, model, err := l.ensureFiles(ctx, e)
	if err != nil {
		return nil, err
	}
	build := l.command
	if build == nil {
		build = realLLMCommand
	}
	dir := filepath.Join(e.dataDir, managedDirName)
	cmd := build(dir, server, model, port)
	if lf, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		cmd.Stdout, cmd.Stderr = lf, lf
		defer func() { _ = lf.Close() }()
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the local model: %w", err)
	}
	l.cmd = cmd
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if llmHealthy(ctx, base) {
			return managedClient(base), nil
		}
		select {
		case <-ctx.Done():
			l.stopLocked()
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	l.stopLocked()
	return nil, errors.New("the local model did not start in time; see server.log in the data folder")
}

// realLLMCommand is the llama.cpp server invocation used outside tests, with the
// same minimal environment as the screenshot browser. The runtime's own libraries
// sit next to the program: Windows finds them there, Linux needs the hint.
func realLLMCommand(dir, server, model string, port int) *exec.Cmd {
	n := runtime.NumCPU()
	if n > 8 {
		n = 8
	}
	cmd := exec.Command(server, "-m", model, "-c", strconv.Itoa(managedCtxTokens), //nolint:gosec // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- G204: no shell; the runtime and model are checksum-verified downloads in the agent's own data folder
		"--host", "127.0.0.1", "--port", strconv.Itoa(port), "-t", strconv.Itoa(n), "--no-webui")
	cmd.Env = shotEnv(dir)
	if runtime.GOOS != "windows" {
		cmd.Env = append(cmd.Env, "LD_LIBRARY_PATH="+dir)
	}
	return cmd
}

// managedClient points the chat client at the managed server (its OpenAI-compatible API).
func managedClient(base string) *aiClient {
	return &aiClient{endpoint: base + "/v1/chat/completions", model: managedModelTag,
		hc: &http.Client{Timeout: 2 * time.Minute}}
}

// llmHealthy reports whether a model server answers on base.
func llmHealthy(ctx context.Context, base string) bool {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/v1/models", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// stopLocalLLM stops the managed server, if it runs.
func (e *Engine) stopLocalLLM() {
	e.llm.mu.Lock()
	defer e.llm.mu.Unlock()
	e.llm.stopLocked()
}

func (l *localLLM) stopLocked() {
	if l.cmd == nil {
		return
	}
	_ = l.cmd.Process.Kill()
	_ = l.cmd.Wait()
	l.cmd = nil
}

// ensureFiles returns the runtime and model files, downloading what is missing.
func (l *localLLM) ensureFiles(ctx context.Context, e *Engine) (string, string, error) {
	if l.fetch != nil {
		return l.fetch(ctx, e)
	}
	dir := filepath.Join(e.dataDir, managedDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	server := filepath.Join(dir, managedServerName())
	model := filepath.Join(dir, managedModelFile)
	st, _ := e.store.LoadSettings()
	modelURL, modelSHA := managedModelSource(st)
	if modelURL == "" || modelSHA == "" {
		return "", "", fmt.Errorf("%w (the local model is not published in this build yet; pick one under Settings or configure a model server)", errAIOff)
	}
	// A model left by a different setting must not be reused silently.
	if have, _ := os.ReadFile(model + ".sha"); fileExists(model) && strings.TrimSpace(string(have)) != modelSHA {
		_ = os.Remove(model)
	}
	if fileExists(server) && fileExists(model) {
		return server, model, nil
	}
	if !fileExists(server) {
		u := e.updater()
		rel, err := u.Latest(ctx)
		if err != nil {
			return "", "", err
		}
		blob, err := u.FetchAsset(ctx, rel, managedRuntimeAsset(), managedRuntimeLimit)
		if err != nil {
			return "", "", fmt.Errorf("downloading the local model runtime: %w", err)
		}
		if err := extractRuntime(blob, dir); err != nil {
			return "", "", err
		}
	}
	if !fileExists(model) {
		if err := downloadPinned(ctx, modelURL, modelSHA, model, managedModelLimit); err != nil {
			return "", "", fmt.Errorf("downloading the local model: %w", err)
		}
		if err := writeFileAtomic(model+".sha", []byte(modelSHA+"\n")); err != nil {
			return "", "", err
		}
	}
	return server, model, nil
}

// managedModelSource is the model to download: the administrator's choice when
// set, else the one this build pins.
func managedModelSource(st Settings) (modelURL, sha string) {
	if st.AIManagedModelURL != "" {
		return st.AIManagedModelURL, st.AIManagedModelSHA
	}
	return managedModelURL, managedModelSHA
}

// extractRuntime unpacks the runtime archive (the program and its libraries)
// into dir. Entry names are reduced to their base name, so an archive can never
// write outside dir, and the total size is bounded.
func extractRuntime(blob []byte, dir string) error {
	zr, err := zip.NewReader(bytes.NewReader(blob), int64(len(blob)))
	if err != nil {
		return fmt.Errorf("the local model runtime archive is not readable: %w", err)
	}
	var total int64
	found := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
			continue
		}
		// Only plain file names are accepted, and the result must still sit
		// directly inside dir (two independent guards against a crafted entry).
		root := filepath.Clean(dir) + string(os.PathSeparator)
		dst := root + base
		if !strings.HasPrefix(dst, root) {
			continue
		}
		if rel, err := filepath.Rel(dir, dst); err != nil || rel != base {
			continue
		}
		total += int64(f.UncompressedSize64)
		if total > managedRuntimeLimit {
			return errors.New("the local model runtime archive is larger than expected")
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		bin, err := io.ReadAll(io.LimitReader(rc, managedRuntimeLimit+1))
		_ = rc.Close()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if base == managedServerName() {
			mode, found = 0o700, true
		}
		if err := writeFileAtomic(dst, bin); err != nil {
			return err
		}
		if err := os.Chmod(dst, mode); err != nil {
			return err
		}
	}
	if !found {
		return fmt.Errorf("the local model runtime archive does not contain %s", managedServerName())
	}
	return nil
}

// downloadPinned fetches url into dst, checking the SHA-256 before anything is kept.
// Cleartext http is only accepted for loopback or private hosts (tests).
func downloadPinned(ctx context.Context, rawURL, wantSHA, dst string, limit int64) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return errors.New("the model address must be an https address")
	}
	if okScheme := u.Scheme == "https" || (u.Scheme == "http" && localHTTPHost(u.Hostname())); !okScheme {
		return errors.New("the model address must be an https address")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	cl := &http.Client{Timeout: 30 * time.Minute}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the model server answered HTTP %d", resp.StatusCode)
	}
	tmp := dst + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: fixed name inside the data folder
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if n > limit {
		_ = os.Remove(tmp)
		return errors.New("the model is larger than expected")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.ToLower(wantSHA) {
		_ = os.Remove(tmp)
		return errors.New("the model does not match its pinned checksum; refusing it")
	}
	return os.Rename(tmp, dst)
}
