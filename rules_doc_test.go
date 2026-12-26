package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// docs/RULES.md is generated from the rule index and the detection tables, so it can
// never drift from what the agent actually does. After changing a rule, regenerate it:
//
//	EASM_UPDATE_RULES=1 go test -run TestRulesReference .
const rulesDoc = "docs/RULES.md"

func TestRulesReference(t *testing.T) {
	// Every finding kind has rule metadata, and the other way round; IDs are unique.
	ids := map[string]string{}
	for kind := range findingCatalog {
		m, ok := ruleIndex[kind]
		if !ok {
			t.Errorf("finding kind %q has no entry in ruleIndex (rules.go)", kind)
			continue
		}
		if other, dup := ids[m.ID]; dup {
			t.Errorf("rule ID %s used by both %q and %q", m.ID, kind, other)
		}
		ids[m.ID] = kind
	}
	for kind := range ruleIndex {
		if _, ok := findingCatalog[kind]; !ok {
			t.Errorf("ruleIndex has %q but findingCatalog (catalog.go) does not explain it", kind)
		}
	}
	want := renderRules()
	if os.Getenv("EASM_UPDATE_RULES") == "1" {
		if err := os.MkdirAll(filepath.Dir(rulesDoc), 0o755); err != nil { //nolint:gosec // G301: a documentation folder in the repository
			t.Fatal(err)
		}
		if err := os.WriteFile(rulesDoc, []byte(want), 0o644); err != nil { //nolint:gosec // G306: a documentation file in the repository
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(rulesDoc)
	if err != nil {
		t.Fatalf("%s is missing; create it with EASM_UPDATE_RULES=1 go test -run TestRulesReference .", rulesDoc)
	}
	if strings.ReplaceAll(string(have), "\r\n", "\n") != want {
		t.Errorf("%s is out of date with the rules in the code; regenerate it with EASM_UPDATE_RULES=1 go test -run TestRulesReference .", rulesDoc)
	}
}

func cell(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ") }

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// renderRules builds the Markdown reference.
func renderRules() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	type rule struct {
		Kind string
		Meta ruleMeta
		Info FindingInfo
	}
	var rules []rule
	for kind, m := range ruleIndex {
		rules = append(rules, rule{kind, m, findingCatalog[kind]})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Meta.ID < rules[j].Meta.ID })

	w("# EASM Agent detection rules\n\n")
	w("This is every check the EASM Agent runs against a monitored domain: the finding it raises, its rule ID, how the evidence is collected, how severe it is and exactly what triggers it, followed by the detection tables (paths, products, ports, platforms and signatures) the rules use.\n\n")
	w("> Generated from the source code (`rules.go`, `catalog.go` and the detection tables) by `rules_doc_test.go`. Do not edit by hand: after changing a rule, run `EASM_UPDATE_RULES=1 go test -run TestRulesReference .`. The test fails when this file and the code disagree.\n\n")

	w("## How findings are produced\n\n")
	w("* **Passive checks** read public DNS, registration data (RDAP) and public sources. They send nothing to the organisation's own servers.\n")
	w("* **Active checks** connect to the organisation's own web servers and are off unless switched on (Settings → Active checks, or the first-scan option when a domain is added). They use read-only `GET` requests and TLS handshakes, follow no redirects, connect only to public routable addresses, and by default only to addresses inside the domain's expected ownership. Exposed-file and login-portal path checks need the separate *exposed files* option.\n")
	w("* **Third-party intelligence** (Shodan InternetDB, Shodan, Censys) is often stale. Its findings are *Unconfirmed* until a second, independent source agrees: Censys, the agent's own active check, SANS ISC attack reports (for flagged addresses), or an analyst. InternetDB and the Shodan API count as one source. Unconfirmed findings are listed but not alerted, counted or reported.\n")
	w("* **Threat intelligence** (look-alike domains, public code, leaked accounts, stolen logins) looks outside the organisation's own attack surface: other people's domains, public code and breaches. It is noisier and serves a threat-intelligence team rather than exposure management, so each check is off unless switched on (Settings → Threat intelligence). Switching one off closes its open findings; accepted risks are kept.\n")
	w("* **Resolution.** A finding resolves automatically only when a later scan actually re-checked the thing it is about and found it fixed; an outage or unreachable server never closes a finding.\n")
	w("* **Severity** is High, Medium, Low or Info; analysts can override it per finding with a reason.\n\n")

	w("## Rule summary\n\n")
	w("| ID | Rule | Finding type | Collection | Severity |\n|---|---|---|---|---|\n")
	for _, r := range rules {
		w("| %s | %s | `%s` | %s | %s |\n", r.Meta.ID, cell(r.Info.Title), r.Kind, cell(r.Meta.Mode), cell(r.Meta.Severity))
	}
	w("\n%d rules.\n\n", len(rules))

	for _, cat := range ruleCategories {
		w("## %s\n\n", cat)
		for _, r := range rules {
			if r.Meta.Category != cat {
				continue
			}
			w("### %s: %s\n\n", r.Meta.ID, r.Info.Title)
			w("* **Finding type:** `%s`\n", r.Kind)
			w("* **Collection:** %s\n", r.Meta.Mode)
			w("* **Triggered when:** %s\n", r.Meta.Trigger)
			w("* **Severity:** %s\n", r.Meta.Severity)
			w("* **Evidence:** %s\n", r.Info.Source)
			w("* **Why it matters:** %s\n", r.Info.Risk)
			w("* **What to do:** %s\n\n", r.Info.Solution)
		}
	}

	w("## Data sources\n\nEvery external source the agent can use, whether it needs a key, what it is sent and which rules it feeds. Each one can be switched off in Settings, and System health shows whether it is working. Sources that publish a whole dataset are downloaded at most once a day (Tor: every 6 hours, slow-changing lists: weekly), checked before use, kept in the encrypted database, and the last good copy stays in use when a download fails.\n\n")
	w("| Source | Used for | Key | Sent to it | Default | Rules |\n|---|---|---|---|---|---|\n")
	for _, s := range dataSources {
		w("| %s | %s | %s | %s | %s | %s |\n", cell(s.Name), cell(s.Kind), cell(s.Key), cell(s.Sends), cell(s.Default), cell(s.Feeds))
	}
	w("\n")

	w("## Detection tables\n\n")

	w("### Login portals and admin consoles (EASM-WEB-001)\n\n")
	w("Recognised on the home page by the product's page title or header, and at the product's own sign-in page when exposed-file checks are on. A match needs the product's wording, so a page that answers every path does not count.\n\n")
	w("| Product | Category | Severity | Where it is checked |\n|---|---|---|---|\n")
	for _, s := range portalSigs {
		where := "Home page"
		if s.Path != "" {
			where = "`" + s.Path + "`"
			if s.Header != "" {
				where += " (or the `" + s.Header + "` header on any page)"
			}
		}
		w("| %s | %s | %s | %s |\n", cell(s.Name), s.Category, titleCase(s.Severity), where)
	}
	w("\n")

	w("### Sensitive files and pages (EASM-WEB-002)\n\n")
	w("Each path is reported only when it answers 200 and its content passes the file's own test, so a site that answers every path with its home page produces nothing. Secret values are never copied into findings.\n\n")
	w("| Path | Severity | What it exposes |\n|---|---|---|\n")
	for _, p := range sensitivePaths {
		w("| `%s` | %s | %s |\n", p.Path, titleCase(p.Severity), cell(p.Why))
	}
	w("\n")

	w("### Unsupported server software (EASM-WEB-014)\n\nReported from the day after the date.\n\n| Product | Version | Support ends |\n|---|---|---|\n")
	for _, e := range supportEnds {
		v := e.Branch
		if e.Note != "" {
			v += " (" + e.Note + ")"
		}
		w("| %s | %s | %s |\n", e.Product, v, e.Until)
	}
	w("\n")

	w("### Vulnerable JavaScript libraries (EASM-WEB-015)\n\n| Library | Versions | Severity | Hole |\n|---|---|---|---|\n")
	for _, l := range jsLibraries {
		for _, v := range jsVulns {
			if v.Slug == l.Slug {
				r := "before " + v.Below
				if v.From != "" {
					r = v.From + " up to, not including, " + v.Below
				}
				w("| %s | %s | %s | %s: %s |\n", l.Name, r, v.Severity, v.CVE, v.What)
			}
		}
	}
	w("\n")

	w("With `retirejs_enabled` on, the rules of the [Retire.js](https://retirejs.github.io/retire.js/) project add about 70 more libraries and more recent holes. They are downloaded weekly; a hole it rates High or Critical is Medium here, others Low.\n\n")

	w("### AI services (EASM-EXP-011)\n\nOne GET each. Nothing is sent to a model.\n\n| Path | Service | Severity |\n|---|---|---|\n")
	for _, a := range aiServices {
		w("| `%s` | %s | %s |\n", a.Path, cell(a.Name), titleCase(a.Severity))
	}
	w("\n")

	w("### API schema paths (EASM-WEB-006)\n\nOn hosts named like developer or test systems every one of these is Low.\n\n| Path | Severity | What it exposes |\n|---|---|---|\n")
	for _, p := range schemaPaths {
		w("| `%s` | %s | %s |\n", p.Path, titleCase(p.Severity), cell(p.Why))
	}
	w("| `/graphql`, `/api/graphql` (POST of a read-only introspection query) | Medium | GraphQL introspection is enabled, so anyone can download the full schema |\n\n")

	w("### Datastore checks (EASM-EXP-006)\n\nOne request each, only to a port exposure data reports open on an address the active checks may reach.\n\n| Port | Service |\n|---|---|\n")
	for _, port := range sortedIntKeys(datastoreChecks) {
		w("| %d | %s |\n", port, cell(datastoreChecks[port].Name))
	}
	w("\n### Weak cipher suites (EASM-TLS-010)\n\n| Code | Suite |\n|---|---|\n")
	for _, code := range sortedUint16Keys(weakSuites) {
		w("| `0x%04X` | %s |\n", code, cell(weakSuites[code]))
	}
	w("\n### Spam blocklists (EASM-MAIL-018)\n\n| Zone | List |\n|---|---|\n")
	for _, z := range dnsblZones {
		w("| `%s` | %s |\n", z.zone, cell(z.name))
	}
	w("\n### Cloud endpoints (EASM-CLOUD-006, EASM-CLOUD-007)\n\n| Name contains or ends with | What it is | Rule |\n|---|---|---|\n")
	for _, s := range lbSuffixes {
		w("| `%s` | %s | EASM-CLOUD-006 |\n", s.suffix, cell(s.name))
	}
	for _, s := range functionSuffixes {
		w("| `%s` | %s | EASM-CLOUD-007 |\n", s.suffix, cell(s.name))
	}
	w("\n")

	w("### Secret formats (EASM-WEB-012)\n\nOnly formats that are secret by themselves are matched. The finding keeps the type, the token's public prefix, its length and a hash, never the value.\n\n| Secret | Severity |\n|---|---|\n")
	for _, sp := range secretPatterns {
		w("| %s | %s |\n", cell(sp.What), titleCase(sp.Severity))
	}
	w("\n")

	w("### Cloud storage checked (EASM-CLOUD-001, EASM-CLOUD-002, EASM-CLOUD-008)\n\nFound from DNS (a name that is an alias for the provider) and from links in the home page and the site's own scripts. One unauthenticated, read-only request each.\n\n| Provider | Can be taken over when missing |\n|---|---|\n")
	for _, p := range []string{"s3", "gcs", "do", "oss", "azure", "firebase-storage", "firebase"} {
		yes := "No"
		if claimableStorage[p] {
			yes = "Yes"
		}
		w("| %s | %s |\n", bucketProvider(p), yes)
	}
	w("\n")

	w("### Debug signs (EASM-WEB-008)\n\nA path of \"(made-up path)\" means the error page for a page that does not exist.\n\n| Path | Recognised by | Severity | What it means |\n|---|---|---|---|\n")
	for _, d := range debugPages {
		path := d.Path
		if path == "" {
			path = "(made-up path)"
		}
		w("| `%s` | `%s` | %s | %s |\n", path, cell(d.Needle), titleCase(d.Severity), cell(d.Why))
	}
	w("\n")

	w("### Default pages (EASM-WEB-003)\n\n| Page | Recognised by |\n|---|---|\n")
	for _, d := range defaultPages {
		w("| %s | `%s` |\n", cell(d.Name), cell(d.Needle))
	}
	w("\n")

	w("### Risky ports (EASM-EXP-001)\n\nOther open ports are recorded in the inventory but are not findings.\n\n| Port | Service | Severity |\n|---|---|---|\n")
	var ports []int
	for p := range riskyPorts {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	for _, p := range ports {
		sev := "Medium"
		if highRiskPorts[p] {
			sev = "High"
		}
		w("| %d | %s | %s |\n", p, cell(riskyPorts[p]), sev)
	}
	w("\n")

	w("### Subdomain-takeover platforms (EASM-DNS-001)\n\nA dangling CNAME to one of these is High, because anyone can claim the unused name there:\n\n")
	sufs := append([]string(nil), takeoverSuffixes...)
	sort.Strings(sufs)
	w("`%s`\n\n", strings.Join(sufs, "`, `"))

	w("### DNS providers where anyone can create a zone (EASM-DNS-008)\n\nA lame delegation to one of these is named in the finding, because the zone can be created there by anyone:\n\n| Nameserver name contains | Provider |\n|---|---|\n")
	for _, p := range cloudDNSProviders {
		w("| `%s` | %s |\n", p.suffix, cell(p.name))
	}
	w("\n")

	w("### CAA authorities (EASM-TLS-012)\n\nA certificate is compared with CAA only when its issuer is recognised here; other issuers are never reported.\n\n| Issuer name contains | Allowed by CAA identifiers |\n|---|---|\n")
	for _, f := range caaFamilies {
		w("| %s | `%s` |\n", cell(strings.Join(f.orgs, ", ")), strings.Join(f.caa, "`, `"))
	}
	w("\n")

	w("### Managed datastores (EASM-CLOUD-003)\n\n| DNS suffix | Service |\n|---|---|\n")
	for _, s := range datastoreSigs {
		w("| `%s` | %s |\n", s.Suffix, cell(s.Provider))
	}
	w("\n")

	w("### DKIM selectors tried (EASM-MAIL-012, EASM-MAIL-024)\n\n`%s`\n\n", strings.Join(commonSelectors, "`, `"))

	w("### Look-alike techniques (EASM-BRAND-001)\n\n")
	w("Variations are generated locally and only looked up in DNS:\n\n")
	w("* typos: a missing, repeated or swapped letter, a neighbouring key (QWERTY), a changed vowel, an added hyphen\n")
	var gl []string
	for _, g := range glyphs {
		gl = append(gl, g[0]+"→"+g[1])
	}
	w("* look-alike characters: %s\n", strings.Join(gl, ", "))
	var cy []string
	for _, k := range sortedRunes(confusable) {
		cy = append(cy, fmt.Sprintf("%c→%c", k, confusable[k]))
	}
	w("* Cyrillic homoglyphs (internationalised domain names): %s\n", strings.Join(cy, ", "))
	w("* added words (`name-word`, `word-name`, `nameword`): `%s`\n", strings.Join(affixes, "`, `"))
	w("* other endings: `.%s`\n\n", strings.Join(otherTLDs, "`, `."))

	w("## Inventory signatures (not findings)\n\nThese identify the cloud and SaaS services the organisation uses, from DNS answers the scan already holds. New services raise an inventory event, not a finding.\n\n")
	sigTable := func(title string, sigs []cloudSig) {
		w("### %s\n\n| Match | Service | Category |\n|---|---|---|\n", title)
		for _, s := range sigs {
			w("| `%s` | %s | %s |\n", s.Suffix, cell(s.Provider), s.Category)
		}
		w("\n")
	}
	sigTable("CNAME targets", cnameSigs)
	sigTable("SPF include: domains", spfSigs)
	sigTable("MX hosts", mxSigs)
	w("### Domain-verification TXT records\n\n| Prefix | Service | Category |\n|---|---|---|\n")
	for _, s := range txtSigs {
		w("| `%s` | %s | %s |\n", s.Prefix, cell(s.Provider), s.Category)
	}
	return b.String()
}

func sortedRunes(m map[rune]rune) []rune {
	var out []rune
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
