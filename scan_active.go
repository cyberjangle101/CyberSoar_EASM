package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// activeData is what the active checks produced during one scan.
type activeData struct {
	enabled bool
	results []*WebResult
	buckets map[string][]BucketResult // host -> results
	shots   map[string][]byte         // "host:port" -> PNG
	scopes  map[string]bool           // things that were checked successfully; only these may resolve findings
	unread  map[string]bool           // web scope and path that did not answer
	lapsed  map[string][]string       // "host:port" -> script domains on that page that are not registered (EASM-WEB-009)
	sniLeak map[string][]string       // address -> internal or unknown names on its default certificate (EASM-TLS-011)
	sniHost map[string]string         // address -> a host name that points at it, to file the finding under
	extra   []dnsxFinding             // network-service and cloud-endpoint findings (scan_net.go)
}

func webScope(host string, port int) string { return "web|" + host + "|" + strconv.Itoa(port) }

// activeScope maps a finding key back to what has to have been checked for it to be resolvable.
func activeScope(key string) string {
	p := strings.Split(key, ":")
	switch {
	case len(p) >= 4 && p[0] == "web":
		return "web|" + p[2] + "|" + p[3]
	case len(p) >= 4 && p[0] == "bucket":
		return "bucket|" + p[2] + "|" + p[3]
	case len(p) >= 5 && p[0] == "net" && p[4] == "axfr":
		return "net|" + p[2] + "|" + p[3] + "|axfr"
	case len(p) >= 4 && p[0] == "net":
		return "net|" + p[2] + "|" + p[3]
	}
	return ""
}

func (a *activeData) reliableFor(key string) bool {
	if a == nil || !a.enabled {
		return false
	}
	sc := activeScope(key)
	if p := strings.SplitN(key, ":", 5); p[0] == "web" && len(p) >= 4 {
		switch p[1] {
		case "exposed-path", "exposed-ai-service":
			if len(p) == 5 && a.unread[sc+"|"+p[4]] {
				return false
			}
		case "malicious-script", "vulnerable-js-library", "missing-security-headers": // read from the home page
			if a.unread[sc+"|/"] {
				return false
			}
		}
	}
	return sc != "" && a.scopes[sc]
}

func schemeFor(port int) string {
	switch port {
	case 443, 8443, 9443:
		return "https"
	}
	return "http"
}

// activePlan chooses what to probe: for each host, one address and the ports to try.
type probeJob struct {
	host, ip string
	port     int
}

func (s *Scanner) gatherActive(ctx context.Context, t *Target, hosts []string, results map[string]*HostResult, wildcard map[string]struct{}, asns map[string]*ASNInfo, intel *intelData) *activeData {
	cfg := s.cfg.Active
	d := &activeData{enabled: cfg.Enabled, buckets: map[string][]BucketResult{}, shots: map[string][]byte{}, scopes: map[string]bool{}, unread: map[string]bool{},
		lapsed: map[string][]string{}, sniLeak: map[string][]string{}, sniHost: map[string]string{}}
	if !cfg.Enabled {
		return d
	}
	pr := s.prober
	if pr == nil {
		pr = NewProber(cfg)
	}
	if s.cfg.Intel.RetireJS {
		pr.retire = s.feeds.JSRules()
	}
	var jobs []probeJob
	var buckets []struct{ host, provider, name string }
	skippedForeign := 0
	for _, h := range hosts {
		hr := results[h]
		if hr == nil || hr.NX {
			continue
		}
		if cfg.Buckets {
			for _, b := range bucketsFor(h, hr.Records["CNAME"]) {
				buckets = append(buckets, struct{ host, provider, name string }{h, b.Provider, b.Name})
			}
		}
		ip := ""
	pick:
		for _, rt := range []string{"A", "AAAA"} {
			for _, v := range hr.Records[rt] {
				if _, w := wildcard[v]; w || !pr.allow(net.ParseIP(v)) {
					continue
				}
				// Only probe what is the organisation's own, unless told otherwise.
				if t.hasOwnershipRules() && !cfg.Foreign {
					if info := asns[v]; info == nil || !t.owns(info) {
						continue
					}
				}
				ip = v
				break pick
			}
		}
		if ip == "" {
			if len(hr.Records["A"])+len(hr.Records["AAAA"]) > 0 {
				skippedForeign++
			}
			continue
		}
		ports := []int{80, 443}
		ports = append(ports, s.store.webPortsFor(ip)...)
		for _, p := range ports {
			jobs = append(jobs, probeJob{h, ip, p})
		}
		if len(jobs)/2 >= cfg.MaxHosts {
			s.log.Warn("active checks capped for this scan; the rest follow on later scans", "cap", cfg.MaxHosts)
			break
		}
	}
	if skippedForeign > 0 {
		s.log.Info("active checks skipped hosts outside the expected ownership", "hosts", skippedForeign)
	}
	s.prog("Checking web services", 80, fmt.Sprintf("%d probes", len(jobs)))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var cr crashes
	sem := make(chan struct{}, cfg.Concurrency)
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(j probeJob) {
			defer wg.Done()
			defer func() { <-sem }()
			defer cr.catch()
			wr := pr.probeWeb(ctx, j.host, j.ip, j.port, schemeFor(j.port))
			wr.Takeover = s.unclaimedService(results[j.host], wr.rootBody)
			wr.rootBody = nil
			if wr.Reached && j.port == 443 && (j.host == t.Domain || j.host == "www."+t.Domain) {
				wr.SecTxt = pr.securityTxt(ctx, j.host, j.ip) // the organisation's main site should say how to report a vulnerability
			}
			mu.Lock()
			if wr.Reached {
				d.results = append(d.results, wr)
				if !wr.Partial {
					d.scopes[webScope(j.host, j.port)] = true
				}
				for _, p := range wr.Unread {
					d.unread[webScope(j.host, j.port)+"|"+p] = true
				}
			}
			mu.Unlock()
		}(j)
	}
	for _, b := range buckets {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(host, provider, name string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer cr.catch()
			br := pr.checkBucket(ctx, provider, name)
			mu.Lock()
			d.buckets[host] = append(d.buckets[host], br)
			if br.Checked {
				d.scopes["bucket|"+host+"|"+name] = true
			}
			mu.Unlock()
		}(b.host, b.provider, b.name)
	}
	wg.Wait()
	cr.raise()
	sort.Slice(d.results, func(i, j int) bool {
		if d.results[i].Host != d.results[j].Host {
			return d.results[i].Host < d.results[j].Host
		}
		return d.results[i].Port < d.results[j].Port
	})

	// EASM-CLOUD-001, -002, -008: storage the pages and scripts link to, which DNS did not name.
	if cfg.Buckets && ctx.Err() == nil {
		checked := map[string]bool{}
		for _, b := range buckets {
			checked[b.provider+"/"+b.name] = true
		}
		var linked []storageRef
		var onHost []string
		for _, wr := range d.results {
			for _, sr := range wr.Storage {
				if k := sr.Provider + "/" + sr.Name; !checked[k] && len(linked) < 40 {
					checked[k] = true
					linked, onHost = append(linked, sr), append(onHost, wr.Host)
				}
			}
		}
		for i, sr := range linked {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(host string, sr storageRef) {
				defer wg.Done()
				defer func() { <-sem }()
				defer cr.catch()
				br := pr.checkBucket(ctx, sr.Provider, sr.Name)
				br.Via = sr.Via
				mu.Lock()
				d.buckets[host] = append(d.buckets[host], br)
				if br.Checked {
					d.scopes["bucket|"+host+"|"+sr.Name] = true
				}
				mu.Unlock()
			}(onHost[i], sr)
		}
		wg.Wait()
		cr.raise()
	}

	// EASM-WEB-009: is every domain the pages load scripts from still registered?
	reg := map[string]regState{}
	for _, wr := range d.results {
		for _, sh := range wr.Scripts {
			dom := registrable(sh)
			if dom == "" || ctx.Err() != nil {
				continue
			}
			switch s.registration(ctx, dom, reg) {
			case regUnregistered:
				d.lapsed[fmt.Sprintf("%s:%d", wr.Host, wr.Port)] = append(d.lapsed[fmt.Sprintf("%s:%d", wr.Host, wr.Port)], dom)
			case regUnknown:
				delete(d.scopes, webScope(wr.Host, wr.Port)) // not fully checked: nothing on this page may be resolved
			}
		}
	}

	// EASM-TLS-011: what each address's default certificate (no SNI) gives away.
	known := map[string]bool{}
	for _, h := range hosts {
		known[h] = true
	}
	for _, wr := range d.results {
		if wr.Scheme != "https" || wr.Port != 443 || ctx.Err() != nil {
			continue
		}
		if _, done := d.sniHost[wr.IP]; done {
			continue
		}
		d.sniHost[wr.IP] = wr.Host
		names, err := pr.defaultCertNames(ctx, wr.IP, 443)
		if err != nil {
			continue
		}
		d.scopes[webScope(wr.IP, 443)] = true
		for _, n := range names {
			bare := strings.TrimPrefix(n, "*.")
			underRoot := bare == t.Domain || strings.HasSuffix(bare, "."+t.Domain)
			if (underRoot && !known[bare] && !strings.HasPrefix(n, "*.")) || (!underRoot && internalName(n)) {
				d.sniLeak[wr.IP] = append(d.sniLeak[wr.IP], n)
			}
		}
	}
	if (cfg.Services || cfg.SNMP) && ctx.Err() == nil {
		s.prog("Checking network services", 84, "databases, DNS, TLS ciphers, cloud endpoints")
		s.gatherNet(ctx, t, results, wildcard, asns, intel, d, pr)
	}
	if s.cfg.Discover.DependencyConfusion && ctx.Err() == nil {
		s.prog("Checking network services", 85, "package names against npm and PyPI")
		s.dependencyConfusion(ctx, d, pr)
	}
	if cfg.Shots && ctx.Err() == nil {
		s.takeShots(ctx, d, cfg)
	}
	return d
}

// takeShots renders pages for the services that answered, within the per-scan cap.
func (s *Scanner) takeShots(ctx context.Context, d *activeData, cfg ActiveCfg) {
	browser, err := findBrowser(cfg.ChromePath)
	if err != nil {
		s.log.Warn("screenshots skipped", "reason", err)
		return
	}
	n := 0
	for _, wr := range d.results {
		if n >= cfg.MaxShots || ctx.Err() != nil {
			break
		}
		if wr.Status < 200 || wr.Status >= 400 {
			continue
		}
		s.prog("Taking screenshots", 86, wr.Host)
		png, err := takeShot(ctx, browser, wr.Scheme, wr.Host, wr.IP, wr.Port, 40*time.Second)
		if err != nil {
			s.log.Warn("screenshot failed", "host", wr.Host, "port", wr.Port, "err", err)
			continue
		}
		d.shots[fmt.Sprintf("%s:%d", wr.Host, wr.Port)] = png
		n++
	}
}

// applyActive stores web services, raises findings, and emits events inside the scan transaction.
func (s *Scanner) applyActive(tx *Tx, root string, d *activeData, now string, emit emitFn, raise raiseFn) error {
	if d == nil || !d.enabled {
		return nil
	}
	byKey := map[string]*WebResult{}
	for _, wr := range d.results {
		byKey[fmt.Sprintf("%s:%d", wr.Host, wr.Port)] = wr
	}
	for _, wr := range d.results {
		isNew, err := tx.UpsertWeb(root, wr, now)
		if err != nil {
			return err
		}
		if isNew {
			emit("web-service", "info", wr.Host, fmt.Sprintf("%s answers (HTTP %d%s)", wr.URL(), wr.Status, titleNote(wr.Title)), true)
		}
		if png, ok := d.shots[fmt.Sprintf("%s:%d", wr.Host, wr.Port)]; ok {
			if err := tx.PutShot(wr.Host, wr.Port, png, now); err != nil {
				return err
			}
		}
		where := fmt.Sprintf("%s:%d", wr.Host, wr.Port)
		k := func(kind string, extra ...string) string {
			return strings.Join(append([]string{"web", kind, wr.Host, strconv.Itoa(wr.Port)}, extra...), ":")
		}
		if ti := wr.TLS; ti != nil {
			switch ti.Problem {
			case "expired":
				raise(k("tls-expired"), "tls-expired", "high", wr.Host, fmt.Sprintf("The certificate on %s expired on %s.", where, ti.NotAfter.UTC().Format("2006-01-02")), "")
			case "hostname":
				raise(k("tls-hostname"), "tls-hostname", "medium", wr.Host, fmt.Sprintf("%s: %s.", where, ti.ProblemText), "")
			case "untrusted", "selfsigned", "invalid":
				raise(k("tls-untrusted"), "tls-untrusted", "medium", wr.Host, fmt.Sprintf("%s: %s.", where, ti.ProblemText), "")
			default:
				if ti.DaysLeft <= 30 {
					sev := "medium"
					if ti.DaysLeft <= 7 {
						sev = "high"
					}
					raise(k("tls-expiring"), "tls-expiring", sev, wr.Host, fmt.Sprintf("The certificate on %s expires in %d day(s), on %s.", where, ti.DaysLeft, ti.NotAfter.UTC().Format("2006-01-02")), "")
				}
			}
			if len(ti.Legacy) > 0 {
				raise(k("tls-legacy"), "tls-legacy", "medium", wr.Host, fmt.Sprintf("%s still accepts %s.", where, strings.Join(ti.Legacy, " and ")), "")
			}
			if ti.WeakKey != "" {
				raise(k("tls-weak-key"), "tls-weak-key", "medium", wr.Host, fmt.Sprintf("The certificate on %s uses %s.", where, ti.WeakKey), "")
			}
			if ti.WeakSig != "" {
				raise(k("tls-weak-signature"), "tls-weak-signature", "medium", wr.Host, fmt.Sprintf("The certificate on %s is signed with %s.", where, ti.WeakSig), "")
			}
			if wr.Status >= 200 && wr.Status < 300 && !wr.HSTS && ti.Problem == "" {
				raise(k("hsts-missing"), "hsts-missing", "low", wr.Host, fmt.Sprintf("%s does not send Strict-Transport-Security, so browsers may still try plain HTTP first.", wr.URL()), "")
			}
		}
		for _, ph := range wr.Portals {
			at := strings.TrimSuffix(wr.URL(), "/") + ph.Path
			raise(k("login-portal", portalSlug(ph.Name)), "login-portal", ph.Severity, wr.Host,
				fmt.Sprintf("%s login is public at %s (%s): %s.", ph.Name, at, strings.ToLower(ph.Category), portalWhy(ph.Category)), "")
		}
		if wr.Takeover != "" {
			raise(k("subdomain-takeover"), "subdomain-takeover", "high", wr.Host, fmt.Sprintf("%s shows the page %s gives for a name nobody has claimed. "+
				"Anyone can create that resource and serve their own content from %s.", wr.URL(), wr.Takeover, wr.Host), "")
		}
		if wr.SecTxt == "missing" {
			raise(k("no-security-txt"), "no-security-txt", "low", wr.Host, fmt.Sprintf("%s has no /.well-known/security.txt telling researchers how to report a vulnerability.", wr.URL()), "")
		}
		if wr.DefaultPg != "" && wr.Status == 200 {
			raise(k("default-page"), "default-page", "low", wr.Host, fmt.Sprintf("%s shows the %s: the service was installed and never set up.", wr.URL(), wr.DefaultPg), "")
		}
		for _, o := range outdatedSoftware(time.Now(), wr.Server, wr.Powered) {
			raise(k("outdated-software", strings.ToLower(o.Product)), "outdated-software", "medium", wr.Host, fmt.Sprintf("%s says it runs %s.", wr.URL(), o.Detail), "")
		}
		for _, j := range wr.OldJS {
			raise(k("vulnerable-js-library", j.Slug), "vulnerable-js-library", j.Severity, wr.Host, fmt.Sprintf("%s uses %s.", wr.URL(), j.Detail), "")
		}
		for _, a := range wr.AI {
			raise(k("exposed-ai-service", a.Path), "exposed-ai-service", a.Severity, wr.Host, fmt.Sprintf("%s%s: %s.", strings.TrimSuffix(wr.URL(), "/"), a.Path, a.Why), "")
		}
		bad := map[string]bool{}
		for _, sh := range wr.Scripts {
			if why := s.badScriptHost(sh); why != "" && !bad[registrable(sh)] {
				bad[registrable(sh)] = true
				raise(k("malicious-script", registrable(sh)), "malicious-script", "high", wr.Host, fmt.Sprintf("%s loads a script from %s. %s.", wr.URL(), sh, why), "")
			}
		}
		for _, h := range wr.Hits {
			raise(k("exposed-path", h.Path), "exposed-path", h.Severity, wr.Host, fmt.Sprintf("%s%s: %s.", strings.TrimSuffix(wr.URL(), "/"), h.Path, h.Why), "")
		}
		base := strings.TrimSuffix(wr.URL(), "/")
		if wr.Listing {
			sev, what := "medium", "anyone can browse and download the files in this folder"
			if len(wr.ListingBig) > 0 {
				sev, what = "high", "anyone can browse it, and it offers archives, dumps or backups: "+strings.Join(wr.ListingBig, ", ")
			}
			raise(k("directory-listing"), "directory-listing", sev, wr.Host, fmt.Sprintf("%s/ shows a directory listing: %s.", base, what), "")
		}
		for _, h := range wr.Schemas {
			raise(k("exposed-api-schema", h.Path), "exposed-api-schema", h.Severity, wr.Host, fmt.Sprintf("%s%s: %s.", base, h.Path, h.Why), "")
		}
		for _, h := range wr.Debug {
			at := base + h.Path
			if h.Path == "/" {
				at = wr.URL()
			} else if strings.HasPrefix(h.Path, "/easm-check-") {
				at = base + " (any missing page)"
			}
			raise(k("debug-mode-enabled", debugSlug(h.Why)), "debug-mode-enabled", h.Severity, wr.Host, fmt.Sprintf("%s: %s.", at, h.Why), "")
		}
		for _, sh := range wr.Secrets {
			raise(k("secret-in-page", sh.Hash), "secret-in-page", sh.Severity, wr.Host, fmt.Sprintf("%s contains %s: %s. Only this masked form is kept; open the page to see it.",
				sh.Where, sh.What, sh.Masked), "")
		}
		if wr.CORS != "" {
			raise(k("cors-credential-leak"), "cors-credential-leak", "high", wr.Host, fmt.Sprintf("%s answers a request from the made-up site %s with Access-Control-Allow-Origin set to that site "+
				"and Access-Control-Allow-Credentials: true, so any web site can read its responses with the visitor's cookies.", wr.URL(), wr.CORS), "")
		}
		if len(wr.Cookies) > 0 {
			sev := "low"
			if len(wr.Portals) > 0 {
				sev = "medium"
			}
			raise(k("insecure-auth-cookie"), "insecure-auth-cookie", sev, wr.Host, fmt.Sprintf("%s sets session or sign-in cookies without protective flags: %s.", wr.URL(), strings.Join(wr.Cookies, "; ")), "")
		}
		if len(wr.NoHeaders) > 0 {
			sev := "low"
			if wr.NoFrameOpt && len(wr.Portals) > 0 {
				sev = "medium" // a sign-in page that can be framed invites clickjacking
			}
			raise(k("missing-security-headers"), "missing-security-headers", sev, wr.Host, fmt.Sprintf("%s does not send %s.", wr.URL(), strings.Join(wr.NoHeaders, ", ")), "")
		}
		for _, dom := range d.lapsed[fmt.Sprintf("%s:%d", wr.Host, wr.Port)] {
			raise(k("second-order-script-takeover", dom), "second-order-script-takeover", "high", wr.Host, fmt.Sprintf("%s loads a script from %s, which is not registered. "+
				"Whoever registers it runs their code in every visitor's browser on this site.", wr.URL(), dom), "")
		}
		if wr.Scheme == "http" && wr.Port == 80 {
			if sec := byKey[fmt.Sprintf("%s:443", wr.Host)]; sec != nil && sec.Status < 500 && !redirectsToHTTPS(wr) {
				raise(k("no-https-redirect"), "no-https-redirect", "low", wr.Host,
					fmt.Sprintf("%s answers over plain HTTP (status %d) instead of sending visitors to the HTTPS site.", wr.URL(), wr.Status), "")
			}
		}
	}
	for _, f := range d.extra {
		raise(f.key, f.kind, f.sev, f.host, f.detail, "")
	}
	for _, ip := range sortedKeys(d.sniLeak) {
		names := d.sniLeak[ip]
		raise("web:tls-sni-hostname-leak:"+ip+":443", "tls-sni-hostname-leak", "low", d.sniHost[ip], fmt.Sprintf("%s, asked without a host name (no SNI), shows a certificate that names %s. "+
			"Default certificates like this map the address to internal or unlisted systems.", ip, strings.Join(names, ", ")), "")
	}
	for host, list := range d.buckets {
		for _, b := range list {
			key := "bucket:%s:" + host + ":" + b.Name
			where := "behind " + host
			if b.Via != "" {
				where = "linked from " + b.Via
			}
			switch {
			case b.Public && b.Provider == "firebase":
				sev, what := "high", "anyone can read the data in it"
				if b.Empty {
					sev, what = "medium", "it is empty now, but anyone could read whatever is stored in it next"
				}
				raise(fmt.Sprintf(key, "firebase"), "firebase-public", sev, host, fmt.Sprintf("The Firebase Realtime Database %s, %s, answers without signing in: %s.", b.Name, where, what), "")
			case b.Public:
				// A bucket the site only links to may be a supplier's: High when its name carries the
				// domain's name, otherwise Medium until someone confirms whose it is.
				sev, note := "high", ""
				if b.Via != "" && !strings.Contains(strings.ToLower(b.Name), domainLabel(root)) {
					sev, note = "medium", " Check whether it is yours: the site links to it, but its name does not carry your domain's."
				}
				raise(fmt.Sprintf(key, "public"), "bucket-public", sev, host, fmt.Sprintf("The %s %s %q, %s, can be listed by anyone on the internet.%s",
					bucketProvider(b.Provider), storageNoun(b.Provider), b.Name, where, note), "")
			case b.Missing && b.Via != "":
				raise(fmt.Sprintf(key, "takeover"), "bucket-takeover", "high", host, fmt.Sprintf("%s loads files from the %s bucket %q, which does not exist. "+
					"Anyone can create it and serve their own files, scripts included, to visitors of your site.", b.Via, bucketProvider(b.Provider), b.Name), "")
			case b.Missing:
				raise(fmt.Sprintf(key, "takeover"), "bucket-takeover", "high", host, fmt.Sprintf("%s points at the %s bucket %q, which does not exist. Anyone can create it and publish content under your name.", host, bucketProvider(b.Provider), b.Name), "")
			}
		}
	}
	return nil
}

// unclaimedService reports a host whose CNAME points at a claimable service (per the
// can-i-take-over-xyz fingerprints) that answers with its "nothing here" page: a
// takeover the NXDOMAIN check cannot see, because the name still resolves.
func (s *Scanner) unclaimedService(hr *HostResult, body []byte) string {
	if hr == nil || len(body) == 0 || !s.cfg.Intel.Takeover {
		return ""
	}
	for _, target := range hr.Records["CNAME"] {
		tp, ok := s.feeds.TakeoverFor(target)
		if ok && tp.Fingerprint != "" && bytes.Contains(body, []byte(tp.Fingerprint)) {
			return tp.Service + " (via " + strings.TrimSuffix(target, ".") + ")"
		}
	}
	return ""
}

// debugSlug names a debug finding by what was found, so each kind gets its own finding key.
func debugSlug(why string) string {
	for _, w := range []string{"Werkzeug", "Django", "Whoops", "ASP.NET", "Ignition", "Symfony"} {
		if strings.Contains(why, w) {
			return strings.ToLower(strings.ReplaceAll(w, ".", ""))
		}
	}
	return "version-headers"
}

func titleNote(t string) string {
	if t == "" {
		return ""
	}
	return ", \"" + t + "\""
}

func redirectsToHTTPS(w *WebResult) bool {
	return w.Status >= 300 && w.Status < 400 && strings.HasPrefix(strings.ToLower(w.Location), "https://")
}
