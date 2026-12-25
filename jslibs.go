package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// EASM-WEB-015: JavaScript libraries with published security holes, recognised from the
// address of a script (any host) or from the banner in the site's own scripts.

// jsLibrary says how to recognise a library. V in Banner stands for the version.
type jsLibrary struct {
	Name, Slug string
	File       *regexp.Regexp // the script's file name; group 1 is the version, if it is there
	Dirs       []string       // folder names that carry its version on public script hosts
	Banner     *regexp.Regexp // the comment at the top of the library
}

const jsVer = `(\d{1,4}\.\d{1,4}(?:\.\d{1,4})?)`

func jsLib(name, slug, file string, dirs []string, banner string) jsLibrary {
	return jsLibrary{name, slug, regexp.MustCompile(`^(?:` + file + `)(?:[-.]v?` + jsVer + `)?(?:[-.](?:slim|min|bundle|pack|full|prod))*\.js$`),
		dirs, regexp.MustCompile(strings.ReplaceAll(banner, "V", jsVer))}
}

var jsLibraries = []jsLibrary{
	jsLib("jQuery", "jquery", `jquery`, []string{"jquery"}, `/\*!?[\s*]*jQuery (?:JavaScript Library )?vV`),
	jsLib("jQuery UI", "jquery-ui", `jquery-ui`, []string{"jqueryui", "jquery-ui", "jquery-ui-dist", "ui"}, `/\*!?[\s*]*jQuery UI (?:- )?v?V`),
	jsLib("Bootstrap", "bootstrap", `bootstrap`, []string{"bootstrap", "twitter-bootstrap"}, `/\*!?[\s*]*Bootstrap vV`),
	jsLib("AngularJS", "angularjs", `angular`, []string{"angularjs", "angular.js", "angular"}, `/\*[\s*]*(?:@license )?AngularJS vV`),
	jsLib("Moment.js", "moment", `moment|moment-with-locales`, []string{"moment.js", "moment"}, `//! moment\.js\s+//! version : V`),
	jsLib("Lodash", "lodash", `lodash`, []string{"lodash.js", "lodash"}, `/\*!?[\s*]*(?:@license[\s*]+)?[Ll]odash v?V`),
	jsLib("Underscore.js", "underscore", `underscore|underscore-umd`, []string{"underscore.js", "underscore"}, `//\s{1,9}Underscore\.js V`),
	jsLib("Handlebars", "handlebars", `handlebars|handlebars\.runtime`, []string{"handlebars.js", "handlebars"}, `/\*[*!\s]*(?:@license[\s*]+)?[Hh]andlebars vV`),
	jsLib("DOMPurify", "dompurify", `purify|dompurify`, []string{"dompurify"}, `/\*! @license DOMPurify V`),
	jsLib("TinyMCE", "tinymce", `tinymce`, []string{"tinymce"}, `/\*\*[\s*]*TinyMCE version V`),
}

// jsVuln is a range of versions with a published hole. An empty From means every earlier version.
type jsVuln struct{ Slug, From, Below, Severity, CVE, What string }

// jsVulns is a short list, checked against the Retire.js project's public data: for each
// library, the holes that matter in a browser. Medium is for ones attackers are known to use,
// or where the library is itself the protection; Low needs the page to use it in a certain way.
var jsVulns = []jsVuln{
	{"jquery", "1.0.3", "3.5.0", "medium", "CVE-2020-11023", "cross-site scripting, known to be exploited"},
	{"jquery-ui", "", "1.13.2", "low", "CVE-2022-31160", "cross-site scripting"},
	{"bootstrap", "", "3.4.1", "low", "CVE-2019-8331", "cross-site scripting"},
	{"bootstrap", "4.0.0", "4.3.1", "low", "CVE-2019-8331", "cross-site scripting"},
	{"angularjs", "", "1.8.0", "medium", "CVE-2020-7676", "cross-site scripting"},
	{"moment", "2.18.0", "2.29.4", "low", "CVE-2022-31129", "a long date can freeze the page"},
	{"lodash", "", "4.17.21", "low", "CVE-2021-23337", "code injection through templates"},
	{"underscore", "1.3.2", "1.12.1", "low", "CVE-2021-23358", "code injection through templates"},
	{"handlebars", "", "4.7.7", "medium", "CVE-2021-23369", "code injection through templates"},
	{"dompurify", "", "3.2.4", "medium", "CVE-2025-26791", "its cross-site scripting filter can be bypassed"},
	{"tinymce", "", "5.11.0", "medium", "CVE-2024-38356", "cross-site scripting"},
	{"tinymce", "6.0.0", "6.8.4", "medium", "CVE-2024-38356", "cross-site scripting"},
	{"tinymce", "7.0.0", "7.2.0", "medium", "CVE-2024-38356", "cross-site scripting"},
}

// compareVersions orders dotted numbers; missing parts count as 0.
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x - y
		}
	}
	return 0
}

// jsUse is a library in a given version, and where it was seen.
type jsUse struct{ Slug, Version, Where string }

// jsFromURL recognises a library in a script's address: a version in the file name
// (jquery-3.4.1.min.js), in a package reference (jquery@3.4.1), or in the folder after the
// library's own name (jquery/3.4.1/jquery.min.js). A version elsewhere in the path is the site's.
func jsFromURL(src string) (jsUse, bool) {
	u, err := url.Parse(strings.TrimSpace(src))
	if err != nil || u.Path == "" {
		return jsUse{}, false
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	segs := strings.Split(strings.ToLower(u.Path), "/")
	file := segs[len(segs)-1]
	for _, l := range jsLibraries {
		m := l.File.FindStringSubmatch(file)
		if m != nil && m[1] != "" {
			return jsUse{l.Slug, m[1], u.String()}, true
		}
		for i, s := range segs {
			if name, ver, ok := strings.Cut(s, "@"); ok && name == l.Slug && (i == 0 || !strings.HasPrefix(segs[i-1], "@")) {
				if v := jsExactVer.FindString(ver); v != "" {
					return jsUse{l.Slug, v, u.String()}, true
				}
			}
			if m != nil && i > 0 && jsExactVer.MatchString(s) && slices.Contains(l.Dirs, segs[i-1]) {
				return jsUse{l.Slug, s, u.String()}, true
			}
		}
	}
	return jsUse{}, false
}

var jsExactVer = regexp.MustCompile(`^` + jsVer + `$`)

// jsInPage finds libraries in the addresses of the scripts a page loads.
func jsInPage(body []byte) []jsUse {
	var out []jsUse
	for _, m := range scriptSrcRe.FindAllSubmatch(body, 50) {
		if u, ok := jsFromURL(string(m[1])); ok {
			out = append(out, u)
		}
	}
	return out
}

// jsInScript finds libraries by the banner they start with; a bundle can hold several.
func jsInScript(body []byte, where string) []jsUse {
	var out []jsUse
	for _, l := range jsLibraries {
		for _, m := range l.Banner.FindAllSubmatch(body, 5) {
			out = append(out, jsUse{l.Slug, string(m[1]), where})
		}
	}
	return out
}

// jsProblem is a library that should be replaced.
type jsProblem struct{ Slug, Severity, Detail string }

// vulnerableJS judges the libraries of one page: at most one problem for each library, about the
// oldest version seen.
func vulnerableJS(uses []jsUse) []jsProblem {
	var out []jsProblem
	for _, l := range jsLibraries {
		var worst *jsUse
		for i := range uses {
			if u := &uses[i]; u.Slug == l.Slug && jsVulnFor(*u) != nil && (worst == nil || compareVersions(u.Version, worst.Version) < 0) {
				worst = u
			}
		}
		if worst == nil {
			continue
		}
		v := jsVulnFor(*worst)
		fix := "fixed in " + v.Below
		if l.Slug == "angularjs" {
			fix += "; the whole AngularJS project ended in January 2022 and has known holes that will not be fixed"
		}
		out = append(out, jsProblem{l.Slug, v.Severity, fmt.Sprintf("%s %s, loaded from %s, has a published security hole (%s: %s), %s", l.Name, worst.Version, truncate(worst.Where, 200), v.CVE, v.What, fix)})
	}
	return out
}

func jsVulnFor(u jsUse) *jsVuln {
	for i, v := range jsVulns {
		if v.Slug == u.Slug && compareVersions(u.Version, v.Below) < 0 && (v.From == "" || compareVersions(u.Version, v.From) >= 0) {
			return &jsVulns[i]
		}
	}
	return nil
}
