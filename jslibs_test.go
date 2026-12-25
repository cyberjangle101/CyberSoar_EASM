package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestJSFromURL(t *testing.T) {
	for src, want := range map[string]string{
		"/js/jquery-3.4.1.min.js":                                                                   "jquery 3.4.1",
		"/js/jquery.min.js?ver=3.4.1":                                                               "", // the site's own marker
		"https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js":                         "jquery 1.12.4",
		"https://code.jquery.com/jquery-1.9.js":                                                     "jquery 1.9",
		"https://code.jquery.com/jquery-3.4.1.slim.min.js":                                          "jquery 3.4.1",
		"https://code.jquery.com/ui/1.12.1/jquery-ui.min.js":                                        "jquery-ui 1.12.1",
		"https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js":                              "jquery 3.4.1",
		"https://unpkg.com/lodash@4":                                                                "",
		"https://unpkg.com/@types/jquery@3.4.1/x.js":                                                "",
		"https://unpkg.com/@acme/jquery@1.0.4/x.js":                                                 "",
		"//maxcdn.bootstrapcdn.com/bootstrap/3.3.7/js/bootstrap.min.js":                             "bootstrap 3.3.7",
		"https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.0.0/js/bootstrap.bundle.min.js": "bootstrap 4.0.0",
		"https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.24.0/moment.min.js":                     "moment 2.24.0",
		"https://ajax.googleapis.com/ajax/libs/angularjs/1.7.8/angular.min.js":                      "angularjs 1.7.8",
		"/assets/1.2.3/jquery.min.js":                                                               "", // the site's version, not jQuery's
		"/js/jquery.validate-1.2.3.js":                                                              "",
		"/js/jquery-migrate-1.4.1.min.js":                                                           "",
		"/js/bootstrap-datepicker-1.6.4.min.js":                                                     "",
		"%zz":                                                                                       "",
	} {
		u, ok := jsFromURL(src)
		if got := strings.TrimSpace(u.Slug + " " + u.Version); got != want || ok != (want != "") {
			t.Errorf("%s: got %q, want %q", src, got, want)
		}
	}
}

func TestJSBannersAndRanges(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"/*! jQuery v3.4.1 | (c) JS Foundation */", "jquery medium"},
		{"/*!\n * jQuery JavaScript Library v1.12.4\n", "jquery medium"},
		{"/*! jQuery v3.5.0 | (c) */", ""},
		{"/*! requires jQuery v1.9.0 or later */", ""},
		{"/*! jQuery UI - v1.12.1 - 2016-09-14", "jquery-ui low"},
		{"/*! jQuery Migrate v3.0.0 */", ""},
		{"/*!\n  * Bootstrap v4.1.3 (https://getbootstrap.com/)", "bootstrap low"},
		{"/*!\n * Bootstrap v3.4.1", ""},
		{"/*!\n  * Bootstrap v5.3.0", ""},
		{"/*\n AngularJS v1.8.2\n", ""},
		{"/*\n AngularJS v1.7.8\n", "angularjs medium"},
		{"//! moment.js\n//! version : 2.24.0\n", "moment low"},
		{"/**\n * @license\n * lodash 4.17.15 (Custom Build) lodash.com/license", "lodash low"},
		{"//     Underscore.js 1.8.3\n", "underscore low"},
		{"/**!\n\n @license\n handlebars v4.0.11\n", "handlebars medium"},
		{"/*! @license DOMPurify 2.3.4 | (c)", "dompurify medium"},
		{"/**\n * TinyMCE version 6.7.0 (2023)", "tinymce medium"},
		{"/**\n * TinyMCE version 5.11.1", ""},
		{"/*! jQuery v3.6.0 */ x /*! jQuery v1.8.3 */", "jquery medium"},
	} {
		got := ""
		for _, p := range vulnerableJS(jsInScript([]byte(c.body), "x.js")) {
			got += p.Slug + " " + p.Severity
		}
		if got != c.want {
			t.Errorf("%q: got %q, want %q", c.body, got, c.want)
		}
	}
	if compareVersions("3.10", "3.9.9") <= 0 || compareVersions("1.9", "1.9.0") != 0 {
		t.Error("versions are compared as text")
	}
	for _, v := range jsVulns {
		if v.Below == "" || v.CVE == "" || (v.Severity != "medium" && v.Severity != "low") {
			t.Errorf("incomplete entry %+v", v)
		}
	}
}

// Raised from a script address and from the site's own bundle; kept when the bundle cannot be
// read; resolved once the page has moved on.
func TestVulnerableJSLibraryFinding(t *testing.T) {
	l := newWebLab(t)
	l.host("shop.example.test", "203.0.113.45")
	bundle, drop := "/*! jQuery v1.12.4 | (c) */", false
	l.serve("203.0.113.45", 80, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<title>Shop</title><script src="https://cdn.example.test/bootstrap/3.3.7/js/bootstrap.min.js"></script><script src="/app.js"></script>`)
		case "/app.js":
			if drop {
				panic(http.ErrAbortHandler)
			}
			_, _ = fmt.Fprint(w, bundle)
		default:
			http.NotFound(w, r)
		}
	}), nil, 0)
	tg := l.h.addTarget("example.test", "AS64500")
	l.h.scanN(tg.ID, 1)
	if f := l.findingFor("vulnerable-js-library", "jQuery 1.12.4"); f == nil || f.Severity != "medium" || !strings.Contains(f.Detail, "/app.js") || !strings.Contains(f.Detail, "fixed in 3.5.0") {
		t.Fatalf("jQuery in the bundle: %+v", f)
	}
	if f := l.findingFor("vulnerable-js-library", "Bootstrap 3.3.7"); f == nil || f.Severity != "low" {
		t.Errorf("Bootstrap by address: %+v", f)
	}
	drop = true
	l.h.scanN(tg.ID, 1)
	if l.findingFor("vulnerable-js-library", "jQuery") == nil {
		t.Error("a script that could not be fetched closed the finding")
	}
	drop, bundle = false, "/*! jQuery v3.7.1 | (c) */"
	l.h.scanN(tg.ID, 1)
	if f := l.findingFor("vulnerable-js-library", "jQuery"); f != nil {
		t.Errorf("still open after the update: %s", f.Detail)
	}
}
