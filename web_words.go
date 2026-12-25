package main

import "strconv"

// statusLabel is a finding's status as people read it; the stored values stay open, ack and resolved.
func statusLabel(s string) string {
	switch s {
	case "open":
		return "Open"
	case "ack":
		return "Risk accepted"
	case "resolved":
		return "Resolved"
	}
	return s
}

// countOf writes a number with its noun: "1 event", "3 events".
func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
