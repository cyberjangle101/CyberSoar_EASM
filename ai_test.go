package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLLM is a stand-in for an OpenAI-compatible chat endpoint (Ollama, or any other).
// It answers with the given raw JSON bodies in order (the last one repeats) and records
// every request it received.
type fakeLLM struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	replies []string
	reqs    []map[string]any
	auth    []string
}

func newFakeLLM(t *testing.T, replies ...string) *fakeLLM {
	f := &fakeLLM{t: t, replies: replies}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, m)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		i := min(len(f.reqs)-1, len(f.replies)-1)
		reply := f.replies[i]
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeLLM) requests() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.reqs...)
}

func (f *fakeLLM) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auth...)
}

// messages returns the "messages" array of request n.
func (f *fakeLLM) messages(n int) []any {
	reqs := f.requests()
	if n >= len(reqs) {
		f.t.Fatalf("only %d requests were made", len(reqs))
	}
	msgs, _ := reqs[n]["messages"].([]any)
	return msgs
}

const (
	llmToolSearch = `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"search","arguments":"{\"query\":\"example\"}"}}]}}]}`
	llmToolScan   = `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_2","type":"function","function":{"name":"request_scan","arguments":"{\"target\":\"example.test\"}"}}]}}]}`
	llmAnswer     = `{"choices":[{"message":{"role":"assistant","content":"There is one finding about example.test."}}]}`
)

// aiReady turns the assistant on in a test agent, pointed at a fake server.
func aiReady(t *testing.T, e *webEnv, srvURL string) {
	t.Helper()
	st := DefaultSettings()
	st.Require2FA = false
	st.AIMode, st.AIBaseURL, st.AIModel = "server", srvURL, "test-model"
	if err := st.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	e.web.aiGap = 0 // no pacing between questions in tests
}

func testWho() *apiWho {
	return &apiWho{User: &User{ID: 1, Username: "tester", Role: RoleViewer}, Role: RoleViewer}
}

func TestAIEndpointValidation(t *testing.T) {
	good := map[string]string{
		"http://127.0.0.1:11434/v1": "http://127.0.0.1:11434/v1/chat/completions",
		"http://10.1.2.3:8080/v1/":  "http://10.1.2.3:8080/v1/chat/completions",
		"https://api.example.com":   "https://api.example.com/chat/completions",
	}
	for in, want := range good {
		got, err := aiEndpoint(in)
		if err != nil || got != want {
			t.Errorf("aiEndpoint(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "not a url", "javascript:alert(1)", "ftp://example.com",
		"http://example.com/v1", // cleartext to a public host
		"http://user:pw@127.0.0.1/v1",
		"http://127.0.0.1:99999/v1",
	} {
		if got, err := aiEndpoint(in); err == nil {
			t.Errorf("aiEndpoint(%q) = %q, want an error", in, got)
		}
	}
}

func TestAssistantRunsAllowedToolThenAnswers(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	llm := newFakeLLM(t, llmToolSearch, llmAnswer)
	aiReady(t, e, llm.srv.URL)
	if err := e.eng.SetSecret(secretAIToken, "sk-test-ai-key"); err != nil {
		t.Fatal(err)
	}

	ans, err := e.web.assistantRun(context.Background(), nil, testWho(), "what do you know about example?")
	if err != nil {
		t.Fatal(err)
	}
	if ans.Text != "There is one finding about example.test." {
		t.Errorf("answer = %q", ans.Text)
	}
	if len(ans.Tools) != 1 || ans.Tools[0] != "search" {
		t.Errorf("tools used = %v", ans.Tools)
	}
	// The key travels as a bearer header and only to the configured endpoint.
	if a := llm.authHeaders(); len(a) < 2 || a[0] != "Bearer sk-test-ai-key" {
		t.Errorf("authorization headers = %v", a)
	}
	// The second request carries the tool result back to the model.
	msgs := llm.messages(1)
	found := false
	for _, raw := range msgs {
		m, _ := raw.(map[string]any)
		if m["role"] == "tool" {
			found = true
			if m["tool_call_id"] != "call_1" {
				t.Errorf("tool_call_id = %v", m["tool_call_id"])
			}
			if c, _ := m["content"].(string); !strings.Contains(c, "findings") {
				t.Errorf("tool result missing: %.100s", c)
			}
		}
	}
	if !found {
		t.Fatal("no tool message was sent back")
	}
}

func TestAssistantNeverRunsNonReadOnlyTools(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	tg := e.addTarget("example.test", "")
	llm := newFakeLLM(t, llmToolScan, llmAnswer)
	aiReady(t, e, llm.srv.URL)

	ans, err := e.web.assistantRun(context.Background(), nil, testWho(), "scan example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Tools) != 0 {
		t.Errorf("a non-read-only tool was run: %v", ans.Tools)
	}
	msgs := llm.messages(1)
	refused := false
	for _, raw := range msgs {
		m, _ := raw.(map[string]any)
		if m["role"] == "tool" {
			if c, _ := m["content"].(string); strings.Contains(c, "not available") {
				refused = true
			}
		}
	}
	if !refused {
		t.Error("the refused tool was not reported back to the model")
	}
	// Nothing was queued for a scan.
	if tg2, _ := e.store.GetTarget(tg.ID); tg2.LastStart != "" {
		t.Error("a scan was started by the assistant")
	}
}

func TestAssistantStopsAfterMaxSteps(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	llm := newFakeLLM(t, llmToolSearch) // always asks for a tool
	aiReady(t, e, llm.srv.URL)

	if _, err := e.web.assistantRun(context.Background(), nil, testWho(), "loop forever"); err == nil {
		t.Fatal("an endless tool loop must be stopped")
	}
	if n := len(llm.requests()); n != aiMaxSteps {
		t.Errorf("model called %d times, want exactly %d", n, aiMaxSteps)
	}
}

func TestAssistantNeedsConfiguration(t *testing.T) {
	e := newWebEnv(t)
	who := testWho()
	if _, err := e.web.assistantRun(context.Background(), nil, who, "hello there"); err == nil || !strings.Contains(err.Error(), "Settings") {
		t.Fatalf("assistant without settings: %v", err)
	}
	st := DefaultSettings()
	st.AIMode, st.AIBaseURL, st.AIModel = "server", "http://127.0.0.1:1", ""
	if err := st.Normalize(); err == nil {
		t.Fatal("enabled without a model was accepted")
	}
}

func TestAssistantPacesRequests(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	llm := newFakeLLM(t, llmAnswer)
	aiReady(t, e, llm.srv.URL)
	e.web.aiGap = time.Hour
	if _, err := e.web.assistantRun(context.Background(), nil, testWho(), "first question"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.web.assistantRun(context.Background(), nil, testWho(), "second question"); err == nil || !strings.Contains(err.Error(), "too quickly") {
		t.Fatalf("second question not paced: %v", err)
	}
}

func TestAssistantWebPage(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	llm := newFakeLLM(t, llmAnswer)
	aiReady(t, e, llm.srv.URL)

	b := e.signedIn("vie", RoleViewer)
	code, body, _ := b.get("/assistant")
	if code != 200 || !strings.Contains(body, "Ask about your findings") {
		t.Fatalf("assistant page: %d", code)
	}
	if code, _, _ := b.postRaw("/assistant", nil); code != 403 {
		t.Errorf("post without CSRF: %d, want 403", code)
	}
	if code, body, _ := b.post("/assistant", map[string][]string{"question": {""}}); code != 200 || !strings.Contains(body, "type a question first") {
		t.Errorf("empty question: %d", code)
	}
	code, body, _ = b.post("/assistant", map[string][]string{"question": {"summarise my findings"}})
	if code != 200 || !strings.Contains(body, "There is one finding about example.test.") {
		t.Fatalf("assistant answer not shown: %d", code)
	}
	admin := e.signedIn("boss", RoleAdmin)
	if _, au, _ := admin.get("/audit"); !strings.Contains(au, "assistant.ask") {
		t.Error("question not audited")
	}
	// A viewer cannot change the settings that drive it.
	if code, _, _ := b.get("/settings"); code != 403 {
		t.Errorf("viewer reached settings: %d", code)
	}
}

func TestAssistantFallsBackToLocalMode(t *testing.T) {
	e := newWebEnv(t)
	seedFindings(t, e)
	b := e.signedIn("vie", RoleViewer)
	code, body, _ := b.post("/assistant", map[string][]string{"question": {"summarise my findings"}})
	if code != 200 || !strings.Contains(body, "Answered locally") || !strings.Contains(body, "2 finding(s)") {
		t.Fatalf("local fallback: %d", code)
	}
	code, body, _ = b.post("/assistant", map[string][]string{"question": {"banana smoothie recipe"}})
	if code != 200 || !strings.Contains(body, "AI assistant is off") {
		t.Fatalf("an unrelated question must explain that no model is set up: %d", code)
	}
}

func TestAssistantManagedMode(t *testing.T) {
	e := newWebEnv(t)
	e.seedExample()
	port := freePort(t)
	e.eng.llm.port = port
	e.eng.llm.command = fakeLLMCommand(port)
	e.eng.llm.fetch = func(context.Context, *Engine) (string, string, error) { return "fake-server", "fake-model", nil }
	defer e.eng.stopLocalLLM()
	st := DefaultSettings()
	st.AIMode = "managed"
	if err := st.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	e.web.aiGap = 0
	ans, err := e.web.assistantRun(context.Background(), nil, testWho(), "hello there")
	if err != nil || !strings.Contains(ans.Text, "managed model") {
		t.Fatalf("managed mode: %+v %v", ans, err)
	}
}

func TestParseChatReplyHandlesOddShapes(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"choices":[]}`, `{"choices":[{}]}`,
		`{"choices":[{"message":{"content":123}}]}`,
		`{"choices":[{"message":{"tool_calls":[{"function":{"name":7}}]}}]}`,
	} {
		_, _ = parseChatReply([]byte(body)) // must never panic
	}
	r, err := parseChatReply([]byte(llmToolSearch))
	if err != nil || len(r.ToolCalls) != 1 || r.ToolCalls[0].Function.Name != "search" {
		t.Fatalf("normal reply parsed wrong: %+v %v", r, err)
	}
	r, err = parseChatReply([]byte(llmAnswer))
	if err != nil || r.Content != "There is one finding about example.test." {
		t.Fatalf("answer parsed wrong: %+v %v", r, err)
	}
}
