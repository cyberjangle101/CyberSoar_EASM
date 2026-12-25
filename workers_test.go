package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
)

// A panic in a worker goroutine cannot be recovered by the goroutine that started it, so
// without crashes it would end the whole agent, not only the scan. Each worker pool must
// hand it back to the scan, which engine.go records as a failed scan.
func TestWorkerPanicFailsTheScanNotTheAgent(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	caught := func(name string, f func()) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil {
				t.Errorf("%s: the panic was lost, so missing results would pass as complete", name)
				return
			}
			if p, ok := r.(workerPanic); !ok || p.String() == "" || !strings.Contains(p.Stack, "goroutine") {
				t.Errorf("%s: got %T %v", name, r, r)
			}
		}()
		f()
	}
	ctx := testCtx(t)
	hosts := strings.Fields(strings.Repeat("a.example.test ", 50)) // more items than workers: none may be left waiting
	cfg := DefaultSettings().Runtime("")
	caught("DNS", func() { (&Scanner{cfg: cfg, log: log}).resolveAll(ctx, hosts) })
	caught("ownership", func() { (&ASNResolver{cfg: cfg.ASN, log: log}).LookupMany(ctx, []string{"203.0.113.1", "203.0.113.2"}) })
	enr := NewEnricher(cfg.Intel, log, "test")
	enr.health = NewHealthBoard()
	caught("exposure data", func() {
		enr.runSource(ctx, "x", hosts, 2, 0, func(context.Context, string) (*IPIntel, error) { panic("bad answer") }, func(*IPIntel, bool) {})
	})
}

func TestDiscoverySourcePanicIsAFailedSource(t *testing.T) {
	h := newHarness(t)
	prev := h.eng.newScanner
	h.eng.newScanner = func(cfg *Config, res *Resolver) *Scanner {
		sc := prev(cfg, res)
		sc.disc.hc = nil // every source now panics
		return sc
	}
	h.seedExample()
	tg := h.scan(h.addTarget("example.test", "").ID)
	if tg.LastStatus != "error" || !strings.Contains(tg.LastError, "all discovery sources failed") {
		t.Errorf("a source that crashes must count as a failed source: %s %s", tg.LastStatus, tg.LastError)
	}
}
