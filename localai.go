package main

// Deterministic local answers: when no AI model is configured, the Assistant page still
// summarises findings and understands simple questions ("high findings", "certificates for
// example.com", "what changed this week"). Everything here is plain matching over the
// data the agent already stored: no model, no network, no training.

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// localFilter is what a question asks of the findings.
type localFilter struct {
	Target   string   // a monitored domain named in the question
	Severity string   // minimum severity ("" = any)
	Words    []string // other words every finding must contain
}

var localSeverityWords = map[string]string{
	"critical": "high", "high": "high", "urgent": "high", "worst": "high",
	"medium": "medium", "moderate": "medium",
	"low": "low", "minor": "low",
	"info": "info", "informational": "info",
}

// stopWords are dropped before matching so "findings on mail servers" looks for "mail".
var localStopWords = map[string]bool{
	"the": true, "a": true, "an": true, "all": true, "any": true, "my": true, "our": true,
	"show": true, "list": true, "find": true, "findings": true, "finding": true, "me": true,
	"what": true, "which": true, "are": true, "is": true, "do": true, "i": true, "have": true,
	"on": true, "in": true, "for": true, "of": true, "from": true, "with": true, "and": true,
	"open": true, "please": true, "get": true, "give": true, "there": true,
}

// parseLocalQuery reads a findings question into a filter. ok is false when nothing
// usable was understood (the caller then offers the summary instead).
func parseLocalQuery(q string, domains []string) (localFilter, bool) {
	var f localFilter
	seen := map[string]bool{}
	for _, raw := range strings.Fields(strings.ToLower(q)) {
		w := strings.Trim(raw, `.,:;!?"'()`)
		if w == "" || localStopWords[w] || seen[w] {
			continue
		}
		if sev, isSev := localSeverityWords[w]; isSev {
			if f.Severity == "" { // the first severity word wins: "high or medium" means high
				f.Severity = sev
			}
			continue
		}
		matchedDomain := false
		for _, d := range domains {
			if w == d || w == strings.TrimSuffix(d, ".") {
				f.Target = d
				matchedDomain = true
				break
			}
		}
		if matchedDomain {
			continue
		}
		// trim a plural "s" so "certificates" and "servers" match stored details
		w = strings.TrimSuffix(w, "s")
		if len(w) >= 3 {
			seen[w] = true
			f.Words = append(f.Words, w)
		}
	}
	return f, f.Severity != "" || f.Target != "" || len(f.Words) > 0
}

// matches reports whether a finding answers the filter. Words are tried against the
// host, kind, detail and domain, case-insensitively.
func (f localFilter) matches(x Finding) bool {
	if f.Target != "" && x.Root != f.Target {
		return false
	}
	if f.Severity != "" && sevRank(x.Severity) < sevRank(f.Severity) {
		return false
	}
	hay := strings.ToLower(x.Host + " " + x.Kind + " " + x.Detail + " " + x.Root)
	for _, w := range f.Words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// localSummary writes a short, deterministic overview of a finding list.
func localSummary(fs []Finding) string {
	if len(fs) == 0 {
		return "No findings match. The attack surface currently has nothing recorded as open."
	}
	bySev := map[string][]Finding{}
	for _, f := range fs {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d finding(s): ", len(fs))
	first := true
	for _, sev := range []string{"high", "medium", "low", "info"} {
		if n := len(bySev[sev]); n > 0 {
			if !first {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%d %s", n, sev)
			first = false
		}
	}
	b.WriteString(".")
	// The most useful next sentence names the worst ones and where they are.
	worst := append([]Finding(nil), bySev["high"]...)
	if len(worst) == 0 {
		worst = append(worst, bySev["medium"]...)
	}
	sort.SliceStable(worst, func(i, j int) bool {
		if worst[i].Root != worst[j].Root {
			return worst[i].Root < worst[j].Root
		}
		return worst[i].Host < worst[j].Host
	})
	if len(worst) > 0 {
		b.WriteString(" Most urgent:")
		for i, f := range worst {
			if i == 5 {
				fmt.Fprintf(&b, " and %d more.", len(worst)-5)
				break
			}
			fmt.Fprintf(&b, " %s (%s on %s).", describeFinding(f).Title, f.Severity, f.Host)
		}
	}
	return b.String()
}

// localAnswer tries to answer a question without a model. ok is false when the
// question needs one.
func (s *Server) localAnswer(q string) (answer string, ok bool, err error) {
	lq := strings.ToLower(q)
	targets, err := s.store.ListTargets()
	if err != nil {
		return "", false, err
	}
	domains := make([]string, 0, len(targets))
	for _, t := range targets {
		domains = append(domains, t.Domain)
	}
	if strings.Contains(lq, "changed") || strings.Contains(lq, "change") || strings.Contains(lq, "event") ||
		strings.Contains(lq, "this week") || strings.Contains(lq, "recent") {
		ev, _, err := s.store.ListEvents(EventFilter{Since: time.Now().UTC().AddDate(0, 0, -7).Format(time.RFC3339), Limit: 200})
		if err != nil {
			return "", false, err
		}
		if len(ev) == 0 {
			return "Nothing changed in the last 7 days.", true, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d change(s) in the last 7 days:", len(ev))
		for i, e := range ev {
			if i == 10 {
				fmt.Fprintf(&b, " …and %d more (see Events).", len(ev)-10)
				break
			}
			fmt.Fprintf(&b, " %s: %s (%s).", e.Kind, clip(e.Detail, 120), e.Host)
		}
		return b.String(), true, nil
	}
	filter, understood := parseLocalQuery(q, domains)
	hasSignal := filter.Severity != "" || filter.Target != ""
	wantSummary := strings.Contains(lq, "summar") || strings.Contains(lq, "overview")
	if understood && !hasSignal && wantSummary {
		fs, err := s.store.ListFindings(filter.Target, "open")
		if err != nil {
			return "", false, err
		}
		return localSummary(fs), true, nil
	}
	if !understood {
		return "", false, nil
	}
	fs, err := s.store.ListFindings(filter.Target, "open")
	if err != nil {
		return "", false, err
	}
	kept := fs[:0]
	for _, f := range fs {
		if filter.matches(f) {
			kept = append(kept, f)
		}
	}
	fs = kept
	if len(fs) == 0 && !hasSignal {
		// Only loose words were given and nothing matched: that is not an answer,
		// it is an unrelated question.
		return "", false, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d open finding(s) match", len(fs))
	if filter.Target != "" {
		fmt.Fprintf(&b, " for %s", filter.Target)
	}
	if filter.Severity != "" {
		fmt.Fprintf(&b, " at %s or above", filter.Severity)
	}
	b.WriteString(".")
	for i, f := range fs {
		if i == 10 {
			fmt.Fprintf(&b, " …and %d more (see Findings).", len(fs)-10)
			break
		}
		fmt.Fprintf(&b, " [%s] %s on %s (/findings/%d/evidence).", f.Severity, describeFinding(f).Title, f.Host, f.ID)
	}
	return b.String(), true, nil
}
