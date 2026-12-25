package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Time to fix: how long findings stay open, and which are past their deadline. A finding's
// deadline is the due date someone gave it, else its severity's target from Settings.

// openedNever marks a finding that was closed because its check was switched off. Nobody fixed
// it, so it must not make the time to fix look better. Reopening it sets a real time again.
const openedNever = "-"

// FixStat is one severity's line in the report's "Time to fix" table.
type FixStat struct {
	Severity    string  `json:"severity"`
	Fixed       int     `json:"fixed"`        // in the report's period
	MedianHours float64 `json:"median_hours"` // of those, from opening to the first scan without it
	Open        int     `json:"open"`
	OldestHours float64 `json:"oldest_open_hours"`
	Overdue     int     `json:"overdue"`
	TargetDays  int     `json:"target_days"` // 0 = none set
}

func (s FixStat) Typical() string { return hoursWords(s.Fixed > 0, s.MedianHours) }
func (s FixStat) Oldest() string  { return hoursWords(s.Open > 0, s.OldestHours) }
func (s FixStat) Target() string {
	if s.TargetDays == 0 {
		return "none"
	}
	return countOf(s.TargetDays, "day", "days")
}

func hoursWords(have bool, h float64) string {
	switch {
	case !have:
		return "–"
	case h < 1:
		return "under an hour"
	case h < 48:
		return countOf(int(h), "hour", "hours")
	}
	return countOf(int(h/24), "day", "days")
}

// FixDays is the target for a severity in days, 0 when there is none.
func (s Settings) FixDays(sev string) int {
	switch strings.ToLower(sev) {
	case "high":
		return s.FixDaysHigh
	case "medium":
		return s.FixDaysMedium
	case "low":
		return s.FixDaysLow
	}
	return 0
}

// fixTargets reads the targets through the read pool, as ListFindings does for its rows.
// Call it before opening a cursor.
func (s *Store) fixTargets() (Settings, error) {
	var v string
	var set Settings
	rows, err := s.reader().Query(`SELECT v FROM meta WHERE k='settings'`)
	if err != nil {
		return set, err
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		if err := rows.Scan(&v); err != nil {
			return set, err
		}
		if err := json.Unmarshal([]byte(v), &set); err != nil {
			return set, fmt.Errorf("reading the settings: %w", err)
		}
	}
	return set, rows.Err()
}

// setFixBy works out the finding's target date.
func (f *Finding) setFixBy(set Settings) {
	days := set.FixDays(f.Severity)
	if t, err := time.Parse(time.RFC3339, f.Opened); err == nil && days > 0 {
		f.FixBy = t.UTC().AddDate(0, 0, days).Format("2006-01-02")
	}
}

// Deadline is the last day to fix the finding (YYYY-MM-DD): its own due date, else its
// severity's target; "" when it has neither.
func (f Finding) Deadline() string {
	if f.Due != "" {
		return f.Due
	}
	return f.FixBy
}

// Overdue reports whether an open finding is past its deadline.
func (f Finding) Overdue() bool {
	d := f.Deadline()
	return f.Status == "open" && d != "" && d < time.Now().UTC().Format("2006-01-02")
}

// fixStats summarises open findings and those fixed in the period, worst severity first.
// Severities with nothing to say are left out.
func fixStats(open, resolved []Finding, set Settings, now time.Time) []FixStat {
	by := map[string]*FixStat{}
	took := map[string][]float64{}
	for _, s := range sevOrder {
		by[s] = &FixStat{Severity: s, TargetDays: set.FixDays(s)}
	}
	for _, f := range open {
		st := by[strings.ToLower(f.Severity)]
		if st == nil {
			continue
		}
		st.Open++
		if f.Overdue() {
			st.Overdue++
		}
		if t, err := time.Parse(time.RFC3339, f.Opened); err == nil {
			st.OldestHours = max(st.OldestHours, now.Sub(t).Hours())
		}
	}
	for _, f := range resolved {
		sev := strings.ToLower(f.Severity)
		from, err := time.Parse(time.RFC3339, f.Opened)
		to, err2 := time.Parse(time.RFC3339, f.LastSeen)
		if by[sev] == nil || err != nil || err2 != nil {
			continue
		}
		took[sev] = append(took[sev], max(0, to.Sub(from).Hours()))
	}
	var out []FixStat
	for _, s := range sevOrder {
		st := by[s]
		st.Fixed, st.MedianHours = len(took[s]), median(took[s])
		if st.Fixed+st.Open > 0 {
			out = append(out, *st)
		}
	}
	return out
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	v = append([]float64(nil), v...)
	sort.Float64s(v)
	n := len(v) / 2
	if len(v)%2 == 1 {
		return v[n]
	}
	return (v[n-1] + v[n]) / 2
}

// fixNote explains the table under it.
const fixNote = "Typical is the median time from when the agent first saw a finding to the first scan without it. Overdue findings are past their due date, or past the target for their severity when they have none. Accepted risks are not counted."
