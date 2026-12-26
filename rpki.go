package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// EASM-DNS-014: the network owner of an address publishes (in the RPKI) who may announce it on
// the internet. An announcement that contradicts this is a mistake or a hijack, and networks
// that check drop it.

const (
	rpkiCacheTTL = 24 * time.Hour
	rpkiMaxAsks  = 40 // new lookups per scan; the rest follow on later scans
	rpkiCacheKey = "rpki-cache"
)

// routeState is RIPEstat's answer for one announcement.
type routeState struct {
	Status string `json:"s"`           // valid, unknown, invalid_asn or invalid_length
	Owners []int  `json:"o,omitempty"` // networks that may announce it
	At     string `json:"t"`
}

func (r routeState) invalid() bool { return strings.HasPrefix(r.Status, "invalid") }

func parseRPKI(body []byte) (routeState, error) {
	var in struct {
		Data struct {
			Status string `json:"status"`
			ROAs   []struct {
				Origin string `json:"origin"`
			} `json:"validating_roas"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return routeState{}, errors.New("unreadable response")
	}
	r := routeState{Status: in.Data.Status}
	switch r.Status {
	case "valid", "unknown", "invalid_asn", "invalid_length":
	default:
		return routeState{}, errors.New("the answer has no known state")
	}
	for _, o := range in.Data.ROAs {
		if n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(o.Origin), "AS")); err == nil && n > 0 && len(r.Owners) < 5 && !containsInt(r.Owners, n) {
			r.Owners = append(r.Owners, n)
		}
	}
	return r, nil
}

func containsInt(l []int, n int) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

// route asks RIPEstat whether a network may announce a prefix.
func (a *ASNResolver) route(ctx context.Context, asn int, prefix string) (routeState, error) {
	base := a.ripeURL
	if base == "" {
		base = "https://stat.ripe.net"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/data/rpki-validation/data.json?resource=%d&prefix=%s", base, asn, url.QueryEscape(prefix)), nil)
	if err != nil {
		return routeState{}, err
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return routeState{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return routeState{}, fmt.Errorf("RIPEstat HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return routeState{}, err
	}
	return parseRPKI(body)
}

// routeCheck is what one scan learned about the announcements of its addresses.
type routeCheck struct {
	state map[string]routeState // prefix -> state
	asn   map[string]*ASNInfo   // prefix -> who announces it
	host  map[string]string     // prefix -> a name that points into it
	all   bool                  // the owner of every address is known
}

// checkRoutes looks up each announced prefix the domain's names point into, once a day.
func (s *Scanner) checkRoutes(ctx context.Context, hosts []string, results map[string]*HostResult, asns map[string]*ASNInfo, asnComplete bool) *routeCheck {
	if !s.cfg.Intel.RPKI {
		return nil
	}
	c := &routeCheck{state: map[string]routeState{}, asn: map[string]*ASNInfo{}, host: map[string]string{}, all: asnComplete}
	for _, h := range hosts {
		hr := results[h]
		if hr == nil {
			continue
		}
		for _, rt := range []string{"A", "AAAA"} {
			for _, ip := range hr.Records[rt] {
				info := asns[ip]
				if info == nil || info.Private || info.ASN <= 0 {
					continue
				}
				if p, err := netip.ParsePrefix(info.Prefix); err == nil && c.host[p.String()] == "" {
					c.asn[p.String()], c.host[p.String()] = info, h
				}
			}
		}
	}
	cache := map[string]routeState{}
	if v, ok, err := s.store.getMeta(rpkiCacheKey); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &cache) // an unreadable cache is asked again
	}
	now := time.Now().UTC()
	fresh := func(r routeState) bool {
		t, err := time.Parse(time.RFC3339, r.At)
		return err == nil && now.Sub(t) < rpkiCacheTTL
	}
	asked, fails := 0, 0
	for _, p := range sortedKeys(c.asn) {
		k := fmt.Sprintf("%d %s", c.asn[p].ASN, p)
		if r, ok := cache[k]; ok && fresh(r) {
			c.state[p] = r
			continue
		}
		if asked >= rpkiMaxAsks || fails >= 3 || ctx.Err() != nil {
			continue
		}
		asked++
		t0 := time.Now()
		r, err := s.asn.route(ctx, c.asn[p].ASN, p)
		s.health.Record("rpki", "scan", err == nil, time.Since(t0), err)
		if err != nil {
			fails++
			s.log.Debug("route check failed", "prefix", p, "err", err)
			continue
		}
		r.At = now.Format(time.RFC3339)
		c.state[p], cache[k] = r, r
	}
	if asked > 0 {
		for k, r := range cache {
			if !fresh(r) {
				delete(cache, k)
			}
		}
		if b, err := json.Marshal(cache); err == nil {
			_ = s.store.setMeta(rpkiCacheKey, string(b)) // only costs a repeated lookup
		}
	}
	return c
}

func (c *routeCheck) apply(root string, raise raiseFn) {
	if c == nil {
		return
	}
	for _, p := range sortedKeys(c.state) {
		r := c.state[p]
		if !r.invalid() {
			continue
		}
		who := c.asn[p]
		sev, why := "high", "the owner of the addresses allows only other networks to announce them"
		if len(r.Owners) > 0 {
			var l []string
			for _, o := range r.Owners {
				l = append(l, "AS"+strconv.Itoa(o))
			}
			why = "the owner of the addresses allows only " + strings.Join(l, ", ") + " to announce them"
		}
		if r.Status == "invalid_length" {
			sev, why = "medium", "the owner of the addresses allows this network to announce them, but not in a block this small"
		}
		raise("rpki:"+root+":"+p, "route-invalid", sev, c.host[p], fmt.Sprintf("%s points into %s, which %s announces to the internet, but %s (RPKI).", c.host[p], p, who.String(), why), "RIPEstat")
	}
}

// reliableFor: closed once the announcement is right again, or no name points into the block.
func (c *routeCheck) reliableFor(key string) bool {
	if c == nil {
		return false
	}
	parts := strings.SplitN(key, ":", 3)
	if len(parts) != 3 {
		return false
	}
	p := parts[2]
	if _, used := c.asn[p]; !used {
		return c.all
	}
	_, known := c.state[p]
	return known
}
