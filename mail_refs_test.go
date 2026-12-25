package main

import (
	"strings"
	"testing"
	"time"
)

// A policy is only as safe as the domains it names: lapsed, broken and over-permissive ones are found.
func TestMailPolicyReferences(t *testing.T) {
	h := newHarness(t)
	const key = "v=DKIM1; k=rsa; p=AAAA"
	h.dns.add(t, `spf.good-mail.test. 60 IN TXT "v=spf1 ip4:198.51.100.0/24 -all"`)
	h.dns.add(t, `good-mail.test. 60 IN A 198.51.100.1`)
	h.dns.add(t, `nested.good-mail.test. 60 IN TXT "v=spf1 include:_spf.lapsed-sender.test -all"`)
	h.dns.add(t, `open.good-mail.test. 60 IN TXT "v=spf1 +all"`)
	h.dns.add(t, `accepting.test._report._dmarc.good-mail.test. 60 IN TXT "v=DMARC1"`)
	h.intel.rdap["held-sender.test"] = rdapBody(time.Now().Add(-5 * 24 * time.Hour))
	cases := []struct {
		domain, spf, dmarc string
		want               map[string]string
		text               string
	}{
		{"accepting.test", "v=spf1 a mx include:spf.good-mail.test -all", "v=DMARC1; p=reject; rua=mailto:d@accepting.test,mailto:x@good-mail.test!10m", nil, ""},
		{"lapsed.test", "v=spf1 include:spf.good-mail.test include:_spf.lapsed-sender.test ~all", "v=DMARC1; p=reject; rua=mailto:d@lapsed.test", map[string]string{"spf-takeover": "high"}, "lapsed-sender.test, which nobody has registered"},
		{"nested.test", "v=spf1 include:nested.good-mail.test -all", "v=DMARC1; p=reject; rua=mailto:d@nested.test", map[string]string{"spf-takeover": "high"}, "lapsed-sender.test"},
		{"ahost.test", "v=spf1 a:out.lapsed-sender.test/24 -all", "v=DMARC1; p=reject; rua=mailto:d@ahost.test", map[string]string{"spf-takeover": "high"}, "lapsed-sender.test"},
		{"held.test", "v=spf1 redirect=_spf.held-sender.test", "v=DMARC1; p=reject; rua=mailto:d@held.test", map[string]string{"spf-takeover": "medium"}, "expired or on hold"},
		{"negated.test", "v=spf1 -a:out.lapsed-sender.test -all include:_spf.lapsed-sender.test", "v=DMARC1; p=reject; rua=mailto:d@negated.test", nil, ""}, // a refusal, and a term after all, give nobody access
		{"broken.test", "v=spf1 include:gone.good-mail.test -all", "v=DMARC1; p=reject; rua=mailto:d@broken.test", map[string]string{"spf-broken-include": "medium"}, "gone.good-mail.test"},
		{"openinc.test", "v=spf1 include:open.good-mail.test -all", "v=DMARC1; p=reject; rua=mailto:d@openinc.test", map[string]string{"spf-permissive": "high"}, "open.good-mail.test"},
		{"noall.test", "v=spf1 ip4:198.51.100.7", "v=DMARC1; p=reject; rua=mailto:d@noall.test", map[string]string{"spf-neutral": "medium"}, "no all"},
		{"nopolicy.test", "v=spf1 -all", "v=DMARC1; rua=mailto:d@nopolicy.test", map[string]string{"dmarc-invalid": "medium"}, "no policy"},
		{"typo.test", "v=spf1 -all", "v=DMARC1; p=rejct; rua=mailto:d@typo.test", map[string]string{"dmarc-invalid": "medium"}, "p=rejct"},
		{"deadreports.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@rep.lapsed-reports.test", map[string]string{"dmarc-report-takeover": "medium"}, "rep.lapsed-reports.test"},
		{"refused.test", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:d@good-mail.test", map[string]string{"dmarc-reports-refused": "low"}, "refused.test._report._dmarc.good-mail.test"},
	}
	watched := []string{"spf-takeover", "spf-broken-include", "spf-permissive", "spf-neutral", "spf-too-many-lookups", "dmarc-invalid", "dmarc-report-takeover", "dmarc-reports-refused", "no-spf", "no-dmarc"}
	ids := map[string]int64{}
	for _, c := range cases {
		mailDomain(t, h, c.domain, []string{c.spf}, c.dmarc, key)
		tg := h.addTarget(c.domain, "")
		ids[c.domain] = tg.ID
		h.scan(tg.ID)
		got := emailCodes(t, h, c.domain)
		for _, code := range watched {
			f, raised := got[code]
			if sev, want := c.want[code]; want != raised || raised && (f.Severity != sev || !strings.Contains(f.Detail, c.text)) {
				t.Errorf("%s: %s raised=%v (want %v): %s %s", c.domain, code, raised, want, f.Severity, f.Detail)
			}
		}
	}

	// A DNS outage must not close it; the domain coming back does.
	h.dns.setServfail(true)
	h.scan(ids["lapsed.test"])
	h.dns.setServfail(false)
	if _, open := emailCodes(t, h, "lapsed.test")["spf-takeover"]; !open {
		t.Error("a failed lookup closed the finding")
	}
	h.dns.add(t, `lapsed-sender.test. 60 IN A 198.51.100.9`)
	h.dns.add(t, `_spf.lapsed-sender.test. 60 IN TXT "v=spf1 -all"`)
	h.scan(ids["lapsed.test"])
	if f, open := emailCodes(t, h, "lapsed.test")["spf-takeover"]; open {
		t.Errorf("still open after the domain was registered: %s", f.Detail)
	}
}

func TestTwoDMARCRecords(t *testing.T) {
	is := dmarcIssues([]string{"v=DMARC1; p=reject", "V=dmarc1 ; p=none", "other"})
	if len(is) != 1 || is[0].Code != "dmarc-invalid" || !strings.Contains(is[0].Detail, "2 DMARC records") {
		t.Errorf("got %+v", is)
	}
	if is := spfIssues([]string{"v=spf1include:x.test -all"}); len(is) != 1 || is[0].Code != "no-spf" {
		t.Errorf("a malformed record counts as SPF: %+v", is)
	}
}

func TestOutdatedSoftware(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		server, powered string
		want            []string
	}{
		{"Microsoft-IIS/7.5", "ASP.NET", []string{"Microsoft-IIS 7.5 (Windows Server 2008 R2), whose security support ended on 14 January 2020"}},
		{"Microsoft-IIS/10.0", "PHP/7.4.33", []string{"PHP 7.4.33, whose security support ended on 28 November 2022"}},
		{"Apache/2.2.15 (CentOS) OpenSSL/1.0.1e PHP/5.3.3", "PHP/5.3.3", []string{"Apache 2.2.15", "OpenSSL 1.0.1e", "PHP 5.3.3"}},
		{"nginx/1.10.3", "PHP/8.2.1", nil},                   // supported until the end of the month; nginx is not judged
		{"Apache/2.4.41 (Ubuntu)", "PHP/7.4.3", nil},         // the distribution may still fix it
		{"Apache", "PHP/7.4.3-4ubuntu2.19", nil},             // likewise
		{"Apache/2.4.6 OpenSSL/1.0.2k-fips", "", nil},        // likewise
		{"Apache/2.20.1", "PHP/70.1", nil},                   // not 2.2, not 7.0
		{"Apache-Coyote/1.1", "Servlet/3.0; JBossAS-6", nil}, // a different product
	} {
		got := outdatedSoftware(now, c.server, c.powered)
		if len(got) != len(c.want) {
			t.Errorf("%q %q: got %+v", c.server, c.powered, got)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i].Detail, w) {
				t.Errorf("%q: got %q, want %q", c.server, got[i].Detail, w)
			}
		}
	}
	if got := outdatedSoftware(now.AddDate(0, 0, 8), "", "PHP/8.2.1"); len(got) != 1 {
		t.Errorf("PHP 8.2 in January 2027: %+v", got)
	}
}
