package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestHelperLLMServer is not a test: when the manager starts this test binary as
// its "model server", this function serves the OpenAI-compatible API until killed.
func TestHelperLLMServer(t *testing.T) {
	if os.Getenv("EASM_FAKE_LLM") != "1" {
		return
	}
	port := os.Getenv("EASM_FAKE_LLM_PORT")
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"local"}]}`))
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hello from the managed model"}}]}`))
	})
	_ = http.ListenAndServe("127.0.0.1:"+port, mux) // blocks until the parent kills this process
}

// freePort returns a loopback port that nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// fakeLLMCommand makes the manager run this test binary as its model server.
func fakeLLMCommand(port int) func(dir, server, model string, p int) *exec.Cmd {
	return func(_, _, _ string, p int) *exec.Cmd {
		if p != port {
			panic("the manager asked for an unexpected port")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperLLMServer$")
		cmd.Env = append(os.Environ(), "EASM_FAKE_LLM=1", "EASM_FAKE_LLM_PORT="+strconv.Itoa(port))
		return cmd
	}
}

func TestManagedLocalModelStartsAndReuses(t *testing.T) {
	h := newHarness(t)
	h.eng.dataDir = h.dir
	port := freePort(t)
	h.eng.llm.port = port
	h.eng.llm.command = fakeLLMCommand(port)
	h.eng.llm.fetch = func(context.Context, *Engine) (string, string, error) { return "fake-server", "fake-model", nil }
	defer h.eng.stopLocalLLM()

	client, err := h.eng.ensureManagedLLM(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if client.endpoint != "http://127.0.0.1:"+strconv.Itoa(port)+"/v1/chat/completions" {
		t.Fatalf("endpoint = %q", client.endpoint)
	}
	rep, err := client.chat(testCtx(t), []map[string]any{{"role": "user", "content": "hi"}}, nil)
	if err != nil || rep.Content != "hello from the managed model" {
		t.Fatalf("chat through the managed model: %+v %v", rep, err)
	}
	first := h.eng.llm.cmd
	again, err := h.eng.ensureManagedLLM(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if h.eng.llm.cmd != first {
		t.Error("a healthy managed model was restarted instead of reused")
	}
	if again.endpoint != client.endpoint {
		t.Error("the reused client points elsewhere")
	}
	h.eng.stopLocalLLM()
	if h.eng.llm.cmd != nil {
		t.Error("the managed model was not stopped")
	}
}

func TestManagedLocalModelNotPublished(t *testing.T) {
	// Pretend this build pins nothing, so the real path runs and finds nothing.
	oldURL, oldSHA := managedModelURL, managedModelSHA
	managedModelURL, managedModelSHA = "", ""
	defer func() { managedModelURL, managedModelSHA = oldURL, oldSHA }()
	h := newHarness(t)
	h.eng.dataDir = h.dir
	h.eng.llm.port = freePort(t)
	if _, err := h.eng.ensureManagedLLM(testCtx(t)); err == nil || !strings.Contains(strings.ToLower(err.Error()), "not published") {
		t.Fatalf("expected a clear not-published error, got %v", err)
	}
}

func TestDownloadPinnedVerifiesChecksum(t *testing.T) {
	payload := []byte("gguf-ish bytes for the test")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(payload) }))
	defer srv.Close()
	dst := t.TempDir() + "/model.gguf"

	if err := downloadPinned(testCtx(t), srv.URL, hex.EncodeToString(sum[:]), dst, 1<<20); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, payload) {
		t.Fatalf("saved model wrong: %v", err)
	}
	// A checksum mismatch keeps nothing.
	bad := t.TempDir() + "/model.gguf"
	if err := downloadPinned(testCtx(t), srv.URL, strings.Repeat("0", 64), bad, 1<<20); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("a wrong checksum was accepted: %v", err)
	}
	if _, err := os.Stat(bad); err == nil {
		t.Error("the unchecked model was kept")
	}
	// The size cap is enforced too.
	if err := downloadPinned(testCtx(t), srv.URL, hex.EncodeToString(sum[:]), t.TempDir()+"/x.gguf", 4); err == nil {
		t.Fatal("an oversized model was accepted")
	}
	// Only https (or a local test address) is acceptable.
	if err := downloadPinned(testCtx(t), "http://models.example.com/x.gguf", hex.EncodeToString(sum[:]), dst, 1<<20); err == nil {
		t.Fatal("a cleartext public address was accepted")
	}
}

func TestManagedModelSourcePrefersTheSetting(t *testing.T) {
	if u, _ := managedModelSource(Settings{}); u != managedModelURL {
		t.Errorf("without a setting the pinned model must be used, got %q", u)
	}
	st := Settings{AIManagedModelURL: "https://m.example/model.gguf", AIManagedModelSHA: strings.Repeat("a", 64)}
	if u, sha := managedModelSource(st); u != st.AIManagedModelURL || sha != st.AIManagedModelSHA {
		t.Errorf("the administrator's model must win: %q %q", u, sha)
	}
}

func TestExtractRuntime(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{
		{"bin/" + managedServerName(), "runtime-bytes"},
		{"ggml.dll", "library-bytes"},
		{"../escape.dll", "traversal-attempt"},
	} {
		w, _ := zw.Create(f.name)
		_, _ = w.Write([]byte(f.body))
	}
	_, _ = zw.Create("empty-dir/")
	_ = zw.Close()
	dir := t.TempDir()
	if err := extractRuntime(buf.Bytes(), dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, managedServerName())); string(b) != "runtime-bytes" {
		t.Fatalf("runtime content = %q", b)
	}
	// The program's libraries are kept (it cannot start without them), and no
	// entry can escape the folder.
	if b, _ := os.ReadFile(filepath.Join(dir, "ggml.dll")); string(b) != "library-bytes" {
		t.Errorf("library missing: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "escape.dll")); string(b) != "traversal-attempt" {
		t.Errorf("a traversal entry was not contained: %q", b)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.dll")); err == nil {
		t.Error("an archive entry escaped its folder")
	}
	// An archive without the runtime is refused.
	var empty bytes.Buffer
	zw = zip.NewWriter(&empty)
	w, _ := zw.Create("README.txt")
	_, _ = w.Write([]byte("nothing here"))
	_ = zw.Close()
	if err := extractRuntime(empty.Bytes(), t.TempDir()); err == nil {
		t.Fatal("a zip without the runtime was accepted")
	}
	if err := extractRuntime([]byte("not a zip"), t.TempDir()); err == nil {
		t.Fatal("garbage was accepted")
	}
}
