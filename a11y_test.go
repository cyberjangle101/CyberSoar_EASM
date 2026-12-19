package main

import (
	"regexp"
	"strings"
	"testing"
)

// The shared chrome should stay usable with a keyboard and a screen reader.
func TestAccessibleChrome(t *testing.T) {
	e := newWebEnv(t)
	b := e.browser()
	b.setup("admin", "correct horse battery")
	code, body, _ := b.get("/findings")
	if code != 200 {
		t.Fatalf("findings page: %d", code)
	}
	for _, want := range []string{
		`lang="en"`,
		`class="skip" href="#main"`, // a skip link before the menu
		`id="main" tabindex="-1"`,   // and its target can take focus
		`aria-current="page"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Flash messages are announced (checked in the shared layout, which only
	// renders one when there is a message).
	layout, err := webFS.ReadFile("web/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(layout), `class="flash {{.Kind}}" role="status"`) {
		t.Error("the flash message is not announced to screen readers")
	}
	if !regexp.MustCompile(`<a href="/findings"[^>]*aria-current="page"`).MatchString(body) {
		t.Error(`aria-current is not on the active "Findings" link`)
	}
	if regexp.MustCompile(`<a href="/assets"[^>]*aria-current`).MatchString(body) {
		t.Error("aria-current is on an inactive link")
	}
	// Focus rings are never removed.
	css, err := webFS.ReadFile("web/static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "a:focus-visible") || !strings.Contains(string(css), "button:focus-visible") {
		t.Error("the stylesheet lacks a visible focus ring for links and buttons")
	}
}
