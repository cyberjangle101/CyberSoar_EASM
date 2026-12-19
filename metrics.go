package main

// Prometheus metrics: a plain-text exposition of the agent's state for scraping
// (GET /metrics with a session or an API token). The format is simple enough to
// write by hand, so no dependency is added for it.

import (
	"fmt"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// metricLabel escapes a label value as the Prometheus text format requires.
func metricLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// metricsText renders the current state in the Prometheus text format.
func (s *Server) metricsText() string {
	var b strings.Builder
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}
	gauge("easm_up", "1 while the agent is serving requests.", 1)
	fmt.Fprintf(&b, "# HELP easm_info Build information.\n# TYPE easm_info gauge\neasm_info{version=\"%s\"} 1\n", metricLabel(version))
	gauge("easm_goroutines", "Goroutines running now.", float64(runtime.NumGoroutine()))

	// Connector health, from the same board the System health page shows.
	items := s.eng.Health().Snapshot()
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	if len(items) > 0 {
		b.WriteString("# HELP easm_connector_up 1 when the last attempt at this connector succeeded.\n# TYPE easm_connector_up gauge\n")
		for _, it := range items {
			up := 0
			if !it.LastFail.After(it.LastOK) {
				up = 1
			}
			fmt.Fprintf(&b, "easm_connector_up{connector=\"%s\"} %d\n", metricLabel(it.Name), up)
		}
		b.WriteString("# HELP easm_connector_last_success_timestamp_seconds When this connector last succeeded.\n# TYPE easm_connector_last_success_timestamp_seconds gauge\n")
		for _, it := range items {
			if !it.LastOK.IsZero() {
				fmt.Fprintf(&b, "easm_connector_last_success_timestamp_seconds{connector=\"%s\"} %d\n", metricLabel(it.Name), it.LastOK.Unix())
			}
		}
		b.WriteString("# HELP easm_connector_last_failure_timestamp_seconds When this connector last failed.\n# TYPE easm_connector_last_failure_timestamp_seconds gauge\n")
		for _, it := range items {
			if !it.LastFail.IsZero() {
				fmt.Fprintf(&b, "easm_connector_last_failure_timestamp_seconds{connector=\"%s\"} %d\n", metricLabel(it.Name), it.LastFail.Unix())
			}
		}
		b.WriteString("# HELP easm_connector_latency_seconds The last measured latency of this connector.\n# TYPE easm_connector_latency_seconds gauge\n")
		for _, it := range items {
			fmt.Fprintf(&b, "easm_connector_latency_seconds{connector=\"%s\"} %g\n", metricLabel(it.Name), float64(it.LatencyMs)/1000)
		}
	}

	// Stored data. A failed query just leaves its metric out.
	count := func(q string, args ...any) (int64, bool) {
		var n int64
		if err := s.store.db.QueryRow(q, args...).Scan(&n); err != nil {
			return 0, false
		}
		return n, true
	}
	if n, ok := count(`SELECT COUNT(*) FROM targets`); ok {
		gauge("easm_targets", "Monitored domains.", float64(n))
	}
	if n, ok := count(`SELECT COUNT(*) FROM targets WHERE last_status='running'`); ok {
		gauge("easm_scans_running", "Scans running now.", float64(n))
	}
	if n, ok := count(`SELECT COUNT(*) FROM events`); ok {
		gauge("easm_events", "Changes recorded.", float64(n))
	}
	if n, ok := count(`SELECT COUNT(*) FROM users`); ok {
		gauge("easm_users", "Accounts.", float64(n))
	}
	if n, ok := count(`SELECT COUNT(*) FROM channels WHERE enabled=1`); ok {
		gauge("easm_channels_enabled", "Enabled alert channels.", float64(n))
	}
	if rows, err := s.store.db.Query(`SELECT status, COUNT(*) FROM findings GROUP BY status`); err == nil {
		type row struct {
			status string
			n      int64
		}
		var list []row
		for rows.Next() {
			var x row
			if rows.Scan(&x.status, &x.n) == nil {
				list = append(list, x)
			}
		}
		_ = rows.Close()
		b.WriteString("# HELP easm_findings Findings by status.\n# TYPE easm_findings gauge\n")
		sort.Slice(list, func(i, j int) bool { return list[i].status < list[j].status })
		for _, x := range list {
			fmt.Fprintf(&b, "easm_findings{status=\"%s\"} %d\n", metricLabel(x.status), x.n)
		}
	}
	return b.String()
}

// metrics serves the Prometheus exposition. A scraper needs no browser: it may
// send an API token instead of a session.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	keys := apiKeys(ip)
	if s.throttled(keys) {
		apiError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}
	authed := false
	if auth := r.Header.Get("Authorization"); auth != "" {
		tok, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok {
			apiError(w, http.StatusUnauthorized, "send the header  Authorization: Bearer <token>")
			return
		}
		if tok, _, err := s.store.TokenByPlain(strings.TrimSpace(tok)); err != nil {
			s.recordFail(keys)
			apiError(w, http.StatusUnauthorized, "the token is not valid, or has expired or been revoked")
			return
		} else if !s.apiLimit.allow("tok:" + strconv.FormatInt(tok.ID, 10)) {
			apiError(w, http.StatusTooManyRequests, "this token is making requests too quickly; slow down")
			return
		}
		s.clearFails(keys)
		authed = true
	} else if s.lookupSession(r) != nil {
		authed = true
	}
	if !authed {
		w.Header().Set("WWW-Authenticate", `Bearer realm="easm"`)
		apiError(w, http.StatusUnauthorized, "sign in, or send  Authorization: Bearer <token>")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprint(w, s.metricsText()) // nosemgrep: go.lang.security.audit.xss.no-fprintf-to-responsewriter.no-fprintf-to-responsewriter -- text/plain, and every dynamic label is escaped by metricLabel; no HTML is written
}
