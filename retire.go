package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// Retire.js's public rules widen EASM-WEB-015 from the built-in list (jslibs.go) to every
// library that project knows. The rules are data: patterns Go's engine does not support are
// skipped, and that engine runs in linear time, so a bad rule cannot hang a scan.

const feedRetire = "feed-retirejs"

// RetireLib is one library as kept in the database.
type RetireLib struct {
	Name    string       `json:"n"`
	Slug    string       `json:"s"`
	Files   []string     `json:"f,omitempty"` // whole file name
	URIs    []string     `json:"u,omitempty"` // anywhere in the address
	Content []string     `json:"c,omitempty"` // in the script itself
	Vulns   []RetireVuln `json:"v"`
}

// RetireVuln is a range of versions with a published hole. An empty From means every earlier version.
type RetireVuln struct {
	From  string `json:"f,omitempty"`
	Below string `json:"b"`
	High  bool   `json:"h,omitempty"`
	ID    string `json:"i,omitempty"`
	What  string `json:"w,omitempty"`
}

// retireSlugs gives a library the name the built-in list uses for it, so it is reported once.
var retireSlugs = map[string]string{"moment.js": "moment", "underscore.js": "underscore"}

// retireSkip are entries that are examples, or parts of a library that has its own entry.
var retireSkip = map[string]bool{"retire-example": true, "dont check": true, "jquery-ui-dialog": true, "jquery-ui-autocomplete": true, "jquery-ui-tooltip": true}

const retireVersion = `[0-9]+(?:\.[0-9]+)+[0-9a-zA-Z.+_-]*`

// retireSlug makes a library's name safe for a finding key.
func retireSlug(name string) string {
	if s := retireSlugs[strings.ToLower(name)]; s != "" {
		return s
	}
	return strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(name)), "-")
}

// dottedRe is the plain numeric start of a version: "3.0.0-beta1" is compared as 3.0.0.
var dottedRe = regexp.MustCompile(`^\d{1,6}(?:\.\d{1,6}){0,4}`)

// parseRetire reads Retire.js's jsrepository.json.
func parseRetire(body []byte) ([]RetireLib, error) {
	var in map[string]struct {
		Vulns []struct {
			Below     string `json:"below"`
			AtOrAbove string `json:"atOrAbove"`
			Severity  string `json:"severity"`
			IDs       struct {
				Summary string   `json:"summary"`
				CVE     []string `json:"CVE"`
				GHSA    string   `json:"githubID"`
			} `json:"identifiers"`
		} `json:"vulnerabilities"`
		Extractors struct {
			File    []string `json:"filename"`
			URI     []string `json:"uri"`
			Content []string `json:"filecontent"`
		} `json:"extractors"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("the Retire.js list is not in the expected format")
	}
	usable := func(l []string) []string {
		var out []string
		for _, p := range l {
			if len(p) > 1000 || !strings.Contains(p, "§§version§§") || len(out) >= 20 {
				continue
			}
			p = strings.ReplaceAll(p, "§§version§§", retireVersion)
			if re, err := regexp.Compile(p); err == nil && re.NumSubexp() > 0 {
				out = append(out, p)
			}
		}
		return out
	}
	var out []RetireLib
	for _, name := range sortedKeys(in) {
		e := in[name]
		l := RetireLib{Name: threatText(name, 40), Slug: retireSlug(name), Files: usable(e.Extractors.File), URIs: usable(e.Extractors.URI), Content: usable(e.Extractors.Content)}
		if retireSkip[name] || l.Slug == "" || len(l.Slug) > 60 || len(l.Files)+len(l.URIs)+len(l.Content) == 0 {
			continue
		}
		for _, v := range e.Vulns {
			below, from := dottedRe.FindString(v.Below), dottedRe.FindString(v.AtOrAbove)
			if below == "" || v.AtOrAbove != "" && from == "" {
				continue
			}
			id := v.IDs.GHSA
			if len(v.IDs.CVE) > 0 {
				id = v.IDs.CVE[0]
			}
			l.Vulns = append(l.Vulns, RetireVuln{From: from, Below: below, High: v.Severity == "high" || v.Severity == "critical",
				ID: threatText(id, 30), What: strings.TrimRight(threatText(v.IDs.Summary, 160), ". ")})
		}
		if len(l.Vulns) > 0 {
			out = append(out, l)
		}
	}
	if len(out) < 20 {
		return nil, fmt.Errorf("the Retire.js list has only %d usable libraries", len(out))
	}
	return out, nil
}

// jsRules are the Retire.js rules ready for use. The zero value and nil find nothing.
type jsRules struct{ libs []jsRuleLib }

type jsRuleLib struct {
	RetireLib
	files, uris []*regexp.Regexp
	content     []jsPattern
}

// jsPattern is a pattern with a text every match must contain: looking for that first is
// hundreds of times faster than running the pattern over a large script.
type jsPattern struct {
	re   *regexp.Regexp
	must []byte
}

// requiredText finds the longest plain text every match of a pattern contains ("" = none known).
func requiredText(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase == 0 {
			return string(re.Rune)
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredText(re.Sub[0])
	case syntax.OpConcat:
		best := ""
		for _, s := range re.Sub {
			if t := requiredText(s); len(t) > len(best) {
				best = t
			}
		}
		return best
	}
	return ""
}

func compileJSRules(libs []RetireLib) *jsRules {
	r := &jsRules{}
	for _, l := range libs {
		c := jsRuleLib{RetireLib: l}
		for _, p := range l.Files {
			if re, err := regexp.Compile(`^(?:` + p + `)$`); err == nil {
				c.files = append(c.files, re)
			}
		}
		for _, p := range l.URIs {
			if re, err := regexp.Compile(p); err == nil {
				c.uris = append(c.uris, re)
			}
		}
		for _, p := range l.Content {
			re, err := regexp.Compile(p)
			if err != nil {
				continue
			}
			must := ""
			if t, err := syntax.Parse(p, syntax.Perl); err == nil {
				must = requiredText(t.Simplify())
			}
			c.content = append(c.content, jsPattern{re, []byte(must)})
		}
		r.libs = append(r.libs, c)
	}
	return r
}

// JSRules returns the Retire.js rules in use (nil when there are none).
func (f *Feeds) JSRules() *jsRules {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.retire
}

// version returns the first version a pattern captured.
func jsVersionIn(groups []string) string {
	for _, g := range groups[1:] {
		if v := dottedRe.FindString(g); strings.Contains(v, ".") {
			return v
		}
	}
	return ""
}

// inPage finds libraries in the addresses of the scripts a page loads.
func (r *jsRules) inPage(body []byte) []jsUse {
	if r == nil {
		return nil
	}
	var out []jsUse
	for _, m := range scriptSrcRe.FindAllSubmatch(body, 50) {
		u, err := url.Parse(strings.TrimSpace(string(m[1])))
		if err != nil || u.Path == "" || len(u.Path) > 500 {
			continue
		}
		u.RawQuery, u.Fragment, u.User = "", "", nil
		addr, file := u.String(), u.Path[strings.LastIndex(u.Path, "/")+1:]
		pkg, pkgVer := packageRef(u.Path)
		for _, l := range r.libs {
			v := l.versionIn(addr, file)
			if v == "" && pkg != "" && (pkg == strings.ToLower(l.Name) || pkg == l.Slug) {
				v = pkgVer
			}
			if v != "" {
				out = append(out, jsUse{l.Slug, v, addr})
			}
		}
	}
	return out
}

// packageRef reads a reference such as /npm/vue@2.6.10/dist/vue.js, or /@angular/core@17.0.0/ with a scope.
func packageRef(path string) (name, ver string) {
	segs := strings.Split(strings.ToLower(path), "/")
	for i, s := range segs {
		n, v, ok := strings.Cut(s, "@")
		if !ok || n == "" {
			continue
		}
		if v = dottedRe.FindString(v); !strings.Contains(v, ".") {
			continue
		}
		if i > 0 && strings.HasPrefix(segs[i-1], "@") {
			n = segs[i-1] + "/" + n
		}
		return n, v
	}
	return "", ""
}

func (l *jsRuleLib) versionIn(addr, file string) string {
	for _, re := range l.files {
		if m := re.FindStringSubmatch(file); m != nil {
			if v := jsVersionIn(m); v != "" {
				return v
			}
		}
	}
	for _, re := range l.uris {
		if m := re.FindStringSubmatch(addr); m != nil {
			if v := jsVersionIn(m); v != "" {
				return v
			}
		}
	}
	return ""
}

// jsRuleBody is how much of a script the Retire.js patterns read.
const jsRuleBody = 1 << 20

// inScript finds libraries by what the script itself says.
func (r *jsRules) inScript(body []byte, where string) []jsUse {
	if r == nil {
		return nil
	}
	body = body[:min(len(body), jsRuleBody)]
	var out []jsUse
	for _, l := range r.libs {
		for _, p := range l.content {
			if !bytes.Contains(body, p.must) {
				continue
			}
			m := p.re.FindSubmatch(body)
			if m == nil {
				continue
			}
			g := make([]string, len(m))
			for i := range m {
				g[i] = string(m[i])
			}
			if v := jsVersionIn(g); v != "" {
				out = append(out, jsUse{l.Slug, v, where})
				break
			}
		}
	}
	return out
}

// problems judges what was found against the Retire.js ranges: at most one problem for each
// library, about its worst hole. Libraries in done were already reported by the built-in list.
func (r *jsRules) problems(uses []jsUse, done []jsProblem) []jsProblem {
	if r == nil {
		return nil
	}
	var out []jsProblem
	for _, l := range r.libs {
		if slices.ContainsFunc(done, func(p jsProblem) bool { return p.Slug == l.Slug }) {
			continue
		}
		var worst RetireVuln
		var in jsUse
		holes, fixed := 0, ""
		for _, u := range uses {
			if u.Slug != l.Slug || in.Version != "" && compareVersions(u.Version, in.Version) >= 0 {
				continue
			}
			n, w, fix := 0, RetireVuln{}, ""
			for _, v := range l.Vulns {
				if compareVersions(u.Version, v.Below) >= 0 || v.From != "" && compareVersions(u.Version, v.From) < 0 {
					continue
				}
				if n++; n == 1 || v.High && !w.High {
					w = v
				}
				if fix == "" || compareVersions(v.Below, fix) > 0 {
					fix = v.Below
				}
			}
			if n > 0 {
				worst, in, holes, fixed = w, u, n, fix
			}
		}
		if holes == 0 {
			continue
		}
		if strings.Contains(fixed, "999") { // the project's way to write "every version of this line"
			fixed = "with no fix for this version line: move to the next major version"
		} else {
			fixed = "fixed in " + fixed
		}
		sev := "low"
		if worst.High {
			sev = "medium"
		}
		what := worst.What
		if worst.ID != "" {
			what = strings.TrimSuffix(worst.ID+": "+what, ": ")
		}
		out = append(out, jsProblem{l.Slug, sev, fmt.Sprintf("%s %s, loaded from %s, has %s (%s), %s", l.Name, in.Version, truncate(in.Where, 200),
			countOf(holes, "published security hole", "published security holes"), what, fixed)})
	}
	return out
}
