package main

// Exploitation context for CVE findings in the report: how likely a CVE is to be
// exploited (EPSS) and whether it is exploited in the wild (CISA KEV). Both are
// already fetched by scans and feeds; this only formats what is known, with no
// network call.

import (
	"fmt"
	"strings"
)

// cveNote appends EPSS / CISA KEV information for each CVE a finding's detail
// names. Unchanged when nothing is known.
func (e *Engine) cveNote(detail string) string {
	var parts []string
	for _, c := range dedupe(cveRe.FindAllString(detail, -1)) {
		var bits []string
		if p, ok := epssCached(c); ok {
			bits = append(bits, fmt.Sprintf("EPSS %.0f%%", p*100))
		}
		if k, ok := e.feeds.KEV(c); ok {
			if k.Added != "" {
				bits = append(bits, "CISA KEV since "+k.Added)
			} else {
				bits = append(bits, "CISA KEV")
			}
		}
		if len(bits) > 0 {
			parts = append(parts, c+": "+strings.Join(bits, ", "))
		}
	}
	if len(parts) == 0 {
		return detail
	}
	return detail + " [" + strings.Join(parts, "; ") + "]"
}
