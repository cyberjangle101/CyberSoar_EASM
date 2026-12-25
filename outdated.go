package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// EASM-WEB-014: server software past the end of its vendor's support, read from the headers
// the server itself sends. Unlike EASM-EXP-004 this needs no exposure data.

// supportEnd is when a product's version branch stopped (or stops) getting security fixes.
type supportEnd struct{ Product, Branch, Note, Until string }

// supportEnds lists the published end dates. A branch that is missing is never reported. Only
// products whose headers name the version reliably are here: nginx, for one, is left out because
// Linux distributions keep fixing old versions without changing the number.
var supportEnds = []supportEnd{
	{"PHP", "4", "", "2008-08-07"}, {"PHP", "5.0", "", "2005-09-05"}, {"PHP", "5.1", "", "2006-08-24"}, {"PHP", "5.2", "", "2011-01-06"},
	{"PHP", "5.3", "", "2014-08-14"}, {"PHP", "5.4", "", "2015-09-14"}, {"PHP", "5.5", "", "2016-07-21"}, {"PHP", "5.6", "", "2018-12-31"},
	{"PHP", "7.0", "", "2019-01-10"}, {"PHP", "7.1", "", "2019-12-01"}, {"PHP", "7.2", "", "2020-11-30"},
	{"PHP", "7.3", "", "2021-12-06"}, {"PHP", "7.4", "", "2022-11-28"}, {"PHP", "8.0", "", "2023-11-26"},
	{"PHP", "8.1", "", "2025-12-31"}, {"PHP", "8.2", "", "2026-12-31"}, {"PHP", "8.3", "", "2027-12-31"}, {"PHP", "8.4", "", "2028-12-31"},
	{"Microsoft-IIS", "6.0", "Windows Server 2003", "2015-07-14"},
	{"Microsoft-IIS", "7.0", "Windows Server 2008", "2020-01-14"}, {"Microsoft-IIS", "7.5", "Windows Server 2008 R2", "2020-01-14"},
	{"Microsoft-IIS", "8.0", "Windows Server 2012", "2023-10-10"}, {"Microsoft-IIS", "8.5", "Windows Server 2012 R2", "2023-10-10"},
	{"Apache", "1.3", "", "2010-02-03"}, {"Apache", "2.0", "", "2013-07-10"}, {"Apache", "2.2", "", "2017-07-11"},
	{"OpenSSL", "0.9.8", "", "2015-12-31"}, {"OpenSSL", "1.0.0", "", "2015-12-31"}, {"OpenSSL", "1.0.1", "", "2016-12-31"},
	{"OpenSSL", "1.0.2", "", "2019-12-31"}, {"OpenSSL", "1.1.0", "", "2019-09-11"}, {"OpenSSL", "1.1.1", "", "2023-09-11"},
}

// distroRe finds a Linux distribution that keeps fixing old PHP and OpenSSL versions itself.
var distroRe = regexp.MustCompile(`(?i)\b(ubuntu|debian|red hat|rocky|almalinux|oracle|suse|amazon|centos stream)\b`)

var bannerRe = regexp.MustCompile(`(?i)\b(PHP|Microsoft-IIS|Apache|OpenSSL)/(\d+(?:\.\d+)*)([^\s,;()]*)`)

// outdated is one product found past its support.
type outdated struct{ Product, Detail string }

// outdatedSoftware reads Server and X-Powered-By style headers. Versions that carry a Linux
// distribution's own build mark ("7.4.3-4ubuntu2.19", "1.0.2k-fips") are skipped, and so are PHP
// and OpenSSL on a server that names such a distribution: it may still be fixing them.
func outdatedSoftware(now time.Time, headers ...string) []outdated {
	var out []outdated
	seen := map[string]bool{}
	distro := distroRe.MatchString(strings.Join(headers, " "))
	for _, h := range headers {
		for _, m := range bannerRe.FindAllStringSubmatch(h, -1) {
			if strings.ContainsAny(m[3], "-+~") || distro && (strings.EqualFold(m[1], "PHP") || strings.EqualFold(m[1], "OpenSSL")) {
				continue
			}
			for _, e := range supportEnds {
				if !strings.EqualFold(e.Product, m[1]) || seen[e.Product] || (m[2] != e.Branch && !strings.HasPrefix(m[2], e.Branch+".")) {
					continue
				}
				end, err := time.Parse("2006-01-02", e.Until)
				if err != nil || !now.After(end.AddDate(0, 0, 1)) {
					continue
				}
				seen[e.Product] = true
				what := e.Product + " " + m[2] + m[3]
				if e.Note != "" {
					what += " (" + e.Note + ")"
				}
				out = append(out, outdated{e.Product, fmt.Sprintf("%s, whose security support ended on %s", what, end.Format("2 January 2006"))})
			}
		}
	}
	return out
}
