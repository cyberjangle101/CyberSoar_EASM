package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func addEvents(t *testing.T, s *Store, evs ...Event) {
	t.Helper()
	tx, err := s.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.TS == "" {
			e.TS = nowUTC()
		}
		if err := tx.AddEvent(e, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func testSender(h *harness) *ChannelSender {
	return newChannelSender(h.store, h.log, func() string { return "https://easm.example" })
}

func TestWebhookChannelSignsAndTracksPosition(t *testing.T) {
	h := newHarness(t)
	var mu sync.Mutex
	var bodies [][]byte
	var sigs []string
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "nope", 500)
			return
		}
		bodies = append(bodies, b)
		sigs = append(sigs, r.Header.Get("X-EASM-Signature")+"|"+r.Header.Get("X-Key"))
	}))
	defer srv.Close()
	addEvents(t, h.store, Event{Root: "a.test", Kind: "tls-expired", Severity: "high", Host: "old.a.test", Detail: "before"})
	id, err := h.store.AddChannel(&Channel{Name: "hook", Kind: chWebhook, MinSev: "medium", Cfg: ChannelCfg{URL: srv.URL + "/tok", Secret: "s3", HeaderName: "X-Key", HeaderValue: "k1"}})
	if err != nil {
		t.Fatal(err)
	}
	cs := testSender(h)
	cs.DispatchAll(context.Background())
	if len(bodies) != 0 {
		t.Fatal("events from before the channel existed were sent")
	}
	addEvents(t, h.store,
		Event{Root: "a.test", Kind: "tls-expired", Severity: "high", Host: "www.a.test", Detail: "cert expired"},
		Event{Root: "a.test", Kind: "subdomain", Severity: "info", Host: "x.a.test", Detail: "new"},
		Event{Root: "a.test", Kind: "dns-removed", Severity: "medium", Host: "gone.a.test", Detail: "removed", NoAlert: true})
	mu.Lock()
	fail = true
	mu.Unlock()
	cs.DispatchAll(context.Background())
	c, _ := h.store.GetChannel(id)
	if c.LastErr == "" || strings.Contains(c.LastErr, "/tok") {
		t.Fatalf("failure should be recorded without the address: %q", c.LastErr)
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	cs.DispatchAll(context.Background())
	cs.DispatchAll(context.Background()) // nothing new: must not repeat
	if len(bodies) != 1 {
		t.Fatalf("want exactly one delivery, got %d", len(bodies))
	}
	var got struct {
		Count  int         `json:"count"`
		Events []hookEvent `json:"events"`
	}
	if err := json.Unmarshal(bodies[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 1 || got.Events[0].Host != "www.a.test" || !strings.HasPrefix(got.Events[0].Link, "https://easm.example/assets/view?") {
		t.Fatalf("filtering by severity / muted events / link wrong: %+v", got)
	}
	m := hmac.New(sha256.New, []byte("s3"))
	m.Write(bodies[0])
	if sigs[0] != "sha256="+hex.EncodeToString(m.Sum(nil))+"|k1" {
		t.Fatalf("signature/header wrong: %s", sigs[0])
	}
}

func TestSlackTeamsBodies(t *testing.T) {
	ev := []Event{{Kind: "exposed-path", Severity: "high", Host: "a.test", Detail: "<script> & stuff"}, {Kind: "tls-expiring", Severity: "low", Host: "b.test", Detail: "soon"}}
	b, _ := json.Marshal(slackBody(ev, "https://e.example"))
	var m map[string]string
	_ = json.Unmarshal(b, &m)
	s := m["text"]
	if strings.Contains(s, "<script>") || !strings.Contains(s, "&lt;script&gt;") || !strings.Contains(s, "e.example/assets/view?id=a.test&amp;type=domain") {
		t.Fatalf("slack body not escaped/linked: %s", s)
	}
	b, _ = json.Marshal(teamsBody(ev, ""))
	if !strings.Contains(string(b), "AdaptiveCard") {
		t.Fatal("teams body not an adaptive card")
	}
}

func TestTeamsBodyEscapesMarkdown(t *testing.T) {
	ev := []Event{{Kind: "sub-takeover", Severity: "high", Host: "h*[x]*_.test", Detail: "**bold** [click](https://evil.example) and `code`"}}
	res := teamsBody(ev, "")
	att := res["attachments"].([]map[string]any)
	card := att[0]["content"].(map[string]any)
	tb := card["body"].([]map[string]any)
	host, _ := tb[1]["text"].(string)
	detail, _ := tb[2]["text"].(string)
	if host != "**h\\*\\[x\\]\\*\\_.test**" {
		t.Errorf("host markdown not escaped: %q", host)
	}
	if strings.Contains(detail, "**bold**") || strings.Contains(detail, "[click](https://evil.example)") {
		t.Errorf("detail could forge links or formatting: %q", detail)
	}
	if !strings.Contains(detail, `\[click\]`) {
		t.Errorf("link syntax not neutralised: %q", detail)
	}
}

func TestSyslogLineCannotForgeLines(t *testing.T) {
	e := Event{ID: 9, TS: "2026-01-01T00:00:00Z\rINJECTED", Root: "a.test", Kind: "k", Severity: "high", Host: "h", Detail: "d"}
	line := syslogLine(e, "cef", "my\rhost name")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("a syslog message must be one line: %q", line)
	}
	if !strings.Contains(line, "myhost_name easm-agent") {
		t.Fatalf("hostname not sanitised: %q", line)
	}
	j := syslogLine(e, "json", "my\rhost name")
	if strings.ContainsAny(j, "\r\n") {
		t.Fatalf("a JSON syslog message must be one line: %q", j)
	}
}

func TestSyslogChannelCEF(t *testing.T) {
	h := newHarness(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	c := &Channel{ID: 1, Name: "siem", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: ln.Addr().String(), Proto: "tcp", Format: "cef"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := Event{ID: 7, TS: "2026-01-02T03:04:05Z", Root: "a.test", Kind: "exposed|path", Severity: "high", Host: "h.a.test", Detail: "x=y\nline2"}
	if err := testSender(h).Send(context.Background(), c, []Event{e}); err != nil {
		t.Fatal(err)
	}
	line := <-got
	if !strings.HasPrefix(line, "<163>1 2026-01-02T03:04:05Z ") || !strings.Contains(line, `CEF:0|EASM Agent|easm-agent|`) ||
		!strings.Contains(line, `|exposed\|path|`) || !strings.Contains(line, `msg=x\=y\nline2`) || strings.Count(line, "\n") != 1 {
		t.Fatalf("bad syslog line: %q", line)
	}
}

// Syslog goes only to private or local addresses, checked when saved and again when connecting.
func TestSyslogOnlyPrivateAddresses(t *testing.T) {
	ok := []string{"10.1.2.3:514", "172.16.0.1:514", "172.31.255.254:6514", "192.168.1.5:6514", "[fd00::1]:514", "127.0.0.1:514", "[::1]:514", "localhost:514"}
	bad := []string{"8.8.8.8:514", "192.0.2.1:514", "172.32.0.1:514", "169.254.169.254:514", "100.64.0.1:514", "[2001:db8::1]:514", "0.0.0.0:514", "224.0.0.1:514", "[::ffff:8.8.8.8]:514"}
	for _, proto := range []string{"udp", "tcp", "tls"} {
		for _, a := range ok {
			c := &Channel{Name: "siem", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: a, Proto: proto, Format: "cef"}}
			if err := c.Validate(); err != nil {
				t.Errorf("%s %s refused: %v", proto, a, err)
			}
		}
		for _, a := range bad {
			c := &Channel{Name: "siem", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: a, Proto: proto, Format: "cef"}}
			if err := c.Validate(); !errors.Is(err, errSyslogPublic) {
				t.Errorf("%s %s accepted (%v)", proto, a, err)
			}
		}
	}
	// a channel saved before this rule, or a name that now resolves elsewhere, is refused at
	// connection time, before anything is sent
	h := newHarness(t)
	for _, proto := range []string{"udp", "tcp", "tls"} {
		c := &Channel{ID: 1, Name: "old", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: "192.0.2.1:514", Proto: proto, Format: "cef"}}
		if err := testSender(h).Send(context.Background(), c, []Event{{ID: 1, Severity: "high", Kind: "x", Detail: "y"}}); !errors.Is(err, errSyslogPublic) {
			t.Errorf("%s: public collector not refused at send: %v", proto, err)
		}
	}
}

func TestSyslogOverTLS(t *testing.T) {
	h := newHarness(t)
	ca := newTestCA(t)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	cert := ca.leaf(t, -time.Hour, time.Hour, "localhost")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if b, _ := io.ReadAll(c); len(b) > 0 { // a refused handshake delivers nothing
					got <- string(b)
				}
			}(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	addr := net.JoinHostPort("localhost", port)
	e := Event{ID: 9, TS: "2026-01-02T03:04:05Z", Root: "a.test", Kind: "exposed-path", Severity: "high", Host: "h.a.test", Detail: "/.git exposed"}
	send := func(cfg ChannelCfg) error {
		c := &Channel{ID: 1, Name: "siem", Kind: chSyslog, MinSev: "low", Cfg: cfg}
		if err := c.Validate(); err != nil {
			return err
		}
		return testSender(h).Send(context.Background(), c, []Event{e})
	}
	// with the internal CA: delivered with RFC 5425 octet-counting framing
	if err := send(ChannelCfg{Addr: addr, Proto: "tls", Format: "json", CAPEM: caPEM}); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	n, rest, ok := strings.Cut(msg, " ")
	if l, err := strconv.Atoi(n); !ok || err != nil || l != len(rest) || !strings.HasPrefix(rest, "<163>1 ") || !strings.Contains(rest, `"type":"exposed-path"`) {
		t.Fatalf("bad RFC 5425 frame: %q", msg)
	}
	// without it the collector's certificate is refused and nothing is sent
	if err := send(ChannelCfg{Addr: addr, Proto: "tls", Format: "cef"}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
	// an administrator may switch verification off explicitly
	if err := send(ChannelCfg{Addr: addr, Proto: "tls", Format: "cef", SkipVerify: true}); err != nil {
		t.Fatal(err)
	}
	if m := <-got; !strings.Contains(m, "CEF:0|EASM Agent|") {
		t.Fatalf("not delivered with verification off: %q", m)
	}
	// a broken CA is refused, and TLS-only options are dropped for UDP and TCP
	if err := send(ChannelCfg{Addr: addr, Proto: "tls", Format: "cef", CAPEM: "not a certificate"}); err == nil {
		t.Fatal("invalid CA accepted")
	}
	c := &Channel{Name: "siem", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: addr, Proto: "tcp", Format: "cef", CAPEM: caPEM, SkipVerify: true}}
	if err := c.Validate(); err != nil || c.Cfg.CAPEM != "" || c.Cfg.SkipVerify {
		t.Fatalf("TLS options kept for TCP: %v %+v", err, c.Cfg)
	}
}

func TestJiraCreatesOneTicketPerFinding(t *testing.T) {
	h := newHarness(t)
	var mu sync.Mutex
	var reqs []map[string]any
	auth := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		reqs = append(reqs, m)
		auth = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write([]byte(`{"key":"SEC-12"}`))
	}))
	defer srv.Close()
	id, err := h.store.AddChannel(&Channel{Name: "jira", Kind: chJira, MinSev: "medium", Cfg: ChannelCfg{URL: srv.URL, Project: "SEC", User: "a@b.c", Token: "tok"}})
	if err != nil {
		t.Fatal(err)
	}
	addEvents(t, h.store,
		Event{Root: "a.test", Kind: "exposed-path", Severity: "high", Host: "www.a.test", Detail: "/.git exposed"},
		Event{Root: "a.test", Kind: "subdomain", Severity: "medium", Host: "n.a.test", Detail: "inventory only"})
	cs := testSender(h)
	cs.DispatchAll(context.Background())
	// the same finding reappearing later must not create a second ticket
	addEvents(t, h.store, Event{Root: "a.test", Kind: "exposed-path", Severity: "high", Host: "www.a.test", Detail: "/.git exposed"})
	cs.DispatchAll(context.Background())
	if len(reqs) != 1 {
		t.Fatalf("want 1 ticket, got %d", len(reqs))
	}
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("auth header %q", auth)
	}
	if k, ok := h.store.ticketFor(id, jiraKey(Event{Root: "a.test", Kind: "exposed-path", Host: "www.a.test", Detail: "/.git exposed"})); !ok || k != "SEC-12" {
		t.Fatal("ticket not remembered")
	}
}

func TestChannelValidationAndSealing(t *testing.T) {
	h := newHarness(t)
	bad := []Channel{
		{Name: "", Kind: chSlack, MinSev: "low", Cfg: ChannelCfg{URL: "https://x"}},
		{Name: "a", Kind: chSlack, MinSev: "low", Cfg: ChannelCfg{URL: "javascript:alert(1)"}},
		{Name: "a", Kind: chSlack, MinSev: "low", Cfg: ChannelCfg{URL: "https://u:p@x"}},
		{Name: "a", Kind: chSyslog, MinSev: "low", Cfg: ChannelCfg{Addr: "nohost", Proto: "udp", Format: "cef"}},
		{Name: "a", Kind: chWebhook, MinSev: "bogus", Cfg: ChannelCfg{URL: "https://x"}},
		{Name: "a", Kind: chWebhook, MinSev: "low", Cfg: ChannelCfg{URL: "https://x", HeaderName: "Bad Name", HeaderValue: "v"}},
		// cleartext http is only for loopback or private addresses: the address carries
		// a signature secret or an auth token
		{Name: "a", Kind: chWebhook, MinSev: "low", Cfg: ChannelCfg{URL: "http://hooks.example/tok"}},
		{Name: "a", Kind: chJira, MinSev: "low", Cfg: ChannelCfg{URL: "http://jira.example.test", Project: "SEC", Token: "t"}},
		{Name: "a", Kind: chWebhook, MinSev: "low", Cfg: ChannelCfg{URL: "https://x:99999"}},
		{Name: "a", Kind: "nope", MinSev: "low"},
	}
	for i := range bad {
		if _, err := h.store.AddChannel(&bad[i]); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	for _, good := range []string{"http://127.0.0.1:9/x", "http://10.0.0.5:9/x", "http://[::1]/x", "http://jira.internal:9/x", "http://nas.local/x", "http://printer.home.arpa/x"} {
		c := &Channel{Name: "g", Kind: chWebhook, MinSev: "low", Cfg: ChannelCfg{URL: good}}
		if err := c.Validate(); err != nil {
			t.Errorf("local cleartext address %q rejected: %v", good, err)
		}
	}
	if _, err := h.store.AddChannel(&Channel{Name: "ok", Kind: chSlack, MinSev: "low", Cfg: ChannelCfg{URL: "https://hooks.example/secret-token"}}); err != nil {
		t.Fatal(err)
	}
	var raw string
	_ = h.store.db.QueryRow(`SELECT cfg FROM channels`).Scan(&raw)
	if strings.Contains(raw, "secret-token") {
		t.Fatal("channel settings stored in clear")
	}
	if redactURL("https://hooks.example/secret-token?x=1") != "https://hooks.example/…" {
		t.Fatal("redact")
	}
}

func TestChannelsPageAdminOnlyAndFlow(t *testing.T) {
	e := newWebEnv(t)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hook.Close()
	for _, role := range []string{RoleViewer, RoleAnalyst} {
		b := e.signedIn("u-"+role, role)
		if code, _, _ := b.get("/settings/channels"); code != 403 {
			t.Errorf("%s reached channels: %d", role, code)
		}
		if code, _, _ := b.post("/settings/channels", url.Values{"name": {"x"}}); code != 403 {
			t.Errorf("%s added a channel: %d", role, code)
		}
	}
	adm := e.signedIn("boss", RoleAdmin)
	if code, body, _ := adm.get("/settings/channels"); code != 200 || !strings.Contains(body, "Add a channel") {
		t.Fatalf("admin page: %d", code)
	}
	adm.post("/settings/channels", url.Values{"name": {"hook"}, "kind": {"webhook"}, "min_sev": {"low"}, "url": {hook.URL + "/secret-token"}})
	_, body, _ := adm.get("/settings/channels")
	if !strings.Contains(body, "hook") || strings.Contains(body, "secret-token") {
		t.Fatal("channel not listed, or its secret address shown")
	}
	list, _ := e.store.ListChannels()
	if len(list) != 1 {
		t.Fatal("not stored")
	}
	id := strconv.FormatInt(list[0].ID, 10)
	adm.post("/settings/channels/"+id+"/test", url.Values{})
	if _, body, _ := adm.get("/settings/channels"); !strings.Contains(body, "Test message sent") {
		t.Fatalf("test not reported: %s", body)
	}
	adm.post("/settings/channels/"+id+"/toggle", url.Values{})
	if c, _ := e.store.GetChannel(list[0].ID); c.Enabled {
		t.Fatal("toggle did not turn it off")
	}
	adm.post("/settings/channels/"+id+"/delete", url.Values{})
	if l, _ := e.store.ListChannels(); len(l) != 0 {
		t.Fatal("not deleted")
	}
}
