package main

import "testing"

func TestRateLimiter(t *testing.T) {
	l := &rateLimiter{rate: 0, burst: 2} // no refill, so the burst is exact
	for i := 1; i <= 2; i++ {
		if !l.allow("a") {
			t.Fatalf("request %d of the burst was refused", i)
		}
	}
	if l.allow("a") {
		t.Fatal("a third request passed the burst")
	}
	if !l.allow("b") {
		t.Fatal("one key's limit must not affect another")
	}
	// A nil limiter (or a zero one) allows everything: the feature can be off.
	var none *rateLimiter
	if !none.allow("x") {
		t.Fatal("a nil limiter must allow")
	}
	if !(&rateLimiter{}).allow("x") {
		t.Fatal("a zero limiter must allow")
	}
}

func TestPerTokenRateLimitOnTheAPI(t *testing.T) {
	e := newWebEnv(t)
	admin := e.signedIn("boss", RoleAdmin)
	tok := makeToken(t, e, admin, "rl", RoleAdmin, "")
	other := makeToken(t, e, admin, "rl-other", RoleAdmin, "")
	e.web.apiLimit = &rateLimiter{rate: 0, burst: 1} // one request per token, then refused
	if c, _ := apiDo(t, e, "GET", "/api/v1/findings", tok, ""); c != 200 {
		t.Fatalf("first request: %d", c)
	}
	if c, _ := apiDo(t, e, "GET", "/api/v1/findings", tok, ""); c != 429 {
		t.Fatalf("second request: %d, want 429", c)
	}
	if c, _ := apiDo(t, e, "GET", "/api/v1/findings", other, ""); c != 200 {
		t.Fatalf("another token was limited too: %d", c)
	}
}
