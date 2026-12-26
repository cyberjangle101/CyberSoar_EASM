package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Active checks talk to the monitored organisation's own servers. Everything here can be switched off,
// read-only (GET and TLS handshakes only) and refuses to connect to non-public addresses, so
// a DNS record that points at an internal address cannot turn the agent into a way into the
// network it runs on.

// ActiveCfg is the runtime form of the active-check settings.
type ActiveCfg struct {
	Enabled     bool
	Foreign     bool // also probe addresses outside the expected ownership
	Paths       bool // look for well-known exposed files
	Buckets     bool // check cloud storage that names point to
	Services    bool // check network services (probe_net.go)
	SNMP        bool // try default SNMP communities
	Shots       bool
	MaxShots    int
	ChromePath  string
	MaxHosts    int
	Concurrency int
	Timeout     time.Duration
}

// nonRoutable lists ranges that isPublicIP does not cover and that must never be probed.
var nonRoutable = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"64:ff9b::/96", "2002::/16", "100::/64", "::/128"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// probeAllowed is the default address policy: public, routable unicast addresses only.
func probeAllowed(ip net.IP) bool {
	if ip == nil || !isPublicIP(ip) {
		return false
	}
	for _, n := range nonRoutable {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// Prober performs the probes.
type Prober struct {
	cfg    ActiveCfg
	allow  func(net.IP) bool // address policy; tests widen it to reach local servers
	roots  *x509.CertPool    // trust anchors (nil = the system's)
	urls   bucketURLs
	retire *jsRules                         // Retire.js rules (nil = only the built-in list)
	to     func(ip string, port int) string // test hook: where to really connect for an address (nil = the address itself)
}

// bucketURLs are the cloud-storage endpoints (overridden in tests).
type bucketURLs struct {
	s3  func(bucket string) string
	gcs func(bucket string) string
	// rewrite redirects the other providers' request URLs (nil = unchanged).
	rewrite func(u string) string
}

// NewProber creates a prober with the safe address policy.
func NewProber(cfg ActiveCfg) *Prober {
	return &Prober{cfg: cfg, allow: probeAllowed, urls: bucketURLs{
		s3:  func(b string) string { return "https://" + b + ".s3.amazonaws.com/" },
		gcs: func(b string) string { return "https://storage.googleapis.com/" + b + "/" },
	}}
}

var errBlockedAddr = errors.New("address is not a public, routable address")

// dialer connects only to addresses the policy accepts. The check runs on the address that is
// actually being connected to, after any DNS lookup, so rebinding tricks do not get around it.
func (p *Prober) dialer() *net.Dialer {
	return &net.Dialer{Timeout: p.cfg.Timeout, Control: func(_, address string, _ syscall.RawConn) error {
		h, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if !p.allow(net.ParseIP(h)) {
			return errBlockedAddr
		}
		return nil
	}}
}

// WebResult is what one probe of a web service found.
type WebResult struct {
	Host, IP   string
	Port       int
	Scheme     string
	Reached    bool // a protocol answer was received (so absence of problems is meaningful)
	Status     int
	Server     string
	Title      string
	Location   string
	HSTS       bool
	Powered    string
	TLS        *TLSInfo
	DefaultPg  string   // name of the default page that is shown, if any
	Listing    bool     // directory listing on /
	ListingBig []string // archives, dumps and backups the listing offers ("" = none)
	Hits       []PathHit
	Schemas    []PathHit    // API descriptions, Swagger UI and GraphQL introspection that answered (EASM-WEB-006)
	Debug      []PathHit    // debuggers, error pages with stack traces and version headers (EASM-WEB-008)
	CORS       string       // the reflected test origin when credentials are allowed too ("" = not reflected)
	CORSKnown  bool         // the CORS request was answered
	Cookies    []string     // session/auth cookies missing Secure or HttpOnly, e.g. "sid (no HttpOnly)"
	NoHeaders  []string     // baseline security headers a 2xx HTML page does not send
	NoFrameOpt bool         // neither X-Frame-Options nor CSP frame-ancestors
	Scripts    []string     // external hosts the home page loads scripts from
	RootJSON   string       // the home page is JSON: "data", "small", "error", or "" (not JSON)
	Portals    []PortalHit  // sign-in pages and consoles recognised (portals.go)
	SecTxt     string       // apex and www over HTTPS only: "present", "missing", or "" (not checked)
	Storage    []storageRef // cloud storage the home page and the site's own scripts link to (EASM-CLOUD-001, -002, -008)
	Secrets    []secretHit  // API keys and other secrets in them, masked (EASM-WEB-012)
	OldJS      []jsProblem  // libraries with published holes (EASM-WEB-015)
	AI         []PathHit    // AI services that answer without a sign-in (EASM-EXP-011)
	Unread     []string     // paths that did not answer this time: what was found there stays open
	Partial    bool         // a script could not be fetched, so nothing on this page may be resolved
	Takeover   string       // the unclaimed service page shown, e.g. "GitHub Pages via x.github.io" ("" = none)
	rootBody   []byte       // the home page, kept only until the takeover check has run
	BodyHash   string
	Err        string
	TLSChecked bool
}

// URL returns the address of the service.
func (w *WebResult) URL() string {
	d := 80
	if w.Scheme == "https" {
		d = 443
	}
	if w.Port == d {
		return w.Scheme + "://" + w.Host + "/"
	}
	return fmt.Sprintf("%s://%s:%d/", w.Scheme, w.Host, w.Port)
}

// PathHit is a sensitive file or page that answered.
type PathHit struct {
	Path, Why, Severity string
}

// TLSInfo is what a TLS handshake showed.
type TLSInfo struct {
	Version     string
	Subject     string
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	Names       []string
	Problem     string // "", "expired", "hostname", "untrusted", "selfsigned", "invalid"
	ProblemText string
	DaysLeft    int
	Legacy      []string // protocol versions below TLS 1.2 that the server still accepts
	LegacyKnown bool     // the legacy check completed
	WeakKey     string   // e.g. "a 1024-bit RSA key" when the key is below 2048-bit RSA strength ("" = fine)
	WeakSig     string   // e.g. "SHA-1" when the certificate is signed with a broken hash ("" = fine)
}

// weakCert judges the certificate's own key and signature, which a handshake can
// accept even when browsers or policies would not.
func weakCert(leaf *x509.Certificate) (key, sig string) {
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 {
			key = fmt.Sprintf("a %d-bit RSA key", n)
		}
	case *ecdsa.PublicKey:
		if n := k.Curve.Params().BitSize; n < 256 {
			key = fmt.Sprintf("a %d-bit ECDSA key", n)
		}
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		sig = "MD5/MD2"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		sig = "SHA-1"
	}
	return key, sig
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// handshake connects to ip:port and completes a TLS handshake offering the given versions.
func (p *Prober) handshake(ctx context.Context, host, ip string, port int, minV, maxV uint16) (*tls.Conn, error) {
	raw, err := p.dialer().DialContext(ctx, "tcp", p.addr(ip, port))
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV} //nolint:gosec // the certificate is judged separately, below, so a bad one can be reported instead of failing the probe // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- intentional, see CLAUDE.md
	c := tls.Client(raw, cfg)
	_ = c.SetDeadline(time.Now().Add(p.cfg.Timeout))
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

// tlsInfo inspects the certificate and protocol support of a TLS service.
func (p *Prober) tlsInfo(ctx context.Context, host, ip string, port int) (*TLSInfo, error) {
	c, err := p.handshake(ctx, host, ip, port, tls.VersionTLS10, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	ti, err := p.certInfo(host, c.ConnectionState())
	if err != nil {
		return nil, err
	}
	// Which old protocol versions does it still speak?
	ti.LegacyKnown = true
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		lc, err := p.handshake(ctx, host, ip, port, v, v)
		if err == nil {
			_ = lc.Close()
			ti.Legacy = append(ti.Legacy, tlsVersionName(v))
		}
	}
	return ti, nil
}

// certInfo judges the certificate a server presented for host.
func (p *Prober) certInfo(host string, st tls.ConnectionState) (*TLSInfo, error) {
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("no certificate presented")
	}
	leaf := st.PeerCertificates[0]
	ti := &TLSInfo{Version: tlsVersionName(st.Version), Subject: leaf.Subject.CommonName, Issuer: leaf.Issuer.CommonName,
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Names: leaf.DNSNames}
	if ti.Subject == "" && len(leaf.DNSNames) > 0 {
		ti.Subject = leaf.DNSNames[0]
	}
	if ti.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		ti.Issuer = leaf.Issuer.Organization[0]
	}
	ti.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	ti.WeakKey, ti.WeakSig = weakCert(leaf)
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: p.roots, CurrentTime: time.Now()})
	if verr != nil {
		ti.Problem, ti.ProblemText = classifyCertError(verr, leaf)
	}
	return ti, nil
}

// classifyCertError turns a verification failure into a short code and sentence.
func classifyCertError(err error, leaf *x509.Certificate) (code, text string) {
	var inv x509.CertificateInvalidError
	var hn x509.HostnameError
	var ua x509.UnknownAuthorityError
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired:
		if time.Now().Before(leaf.NotBefore) {
			return "invalid", "the certificate is not valid yet"
		}
		return "expired", "the certificate has expired"
	case errors.As(err, &hn):
		return "hostname", "the certificate does not cover this host name (it is for " + strings.Join(leaf.DNSNames, ", ") + ")"
	case errors.As(err, &ua):
		if leaf.Issuer.String() == leaf.Subject.String() && leaf.CheckSignatureFrom(leaf) == nil {
			return "selfsigned", "the certificate is self-signed, so browsers do not trust it"
		}
		return "untrusted", "the certificate was issued by an authority browsers do not trust, or the chain is incomplete"
	}
	return "invalid", "the certificate is not valid: " + err.Error()
}

// fetched is a small HTTP answer.
type fetched struct {
	Status int
	Header http.Header
	Body   []byte
}

const probeBody = 64 << 10

// fetch performs one GET against ip:port, presenting host as the server name. Redirects are not followed.
func (p *Prober) fetch(ctx context.Context, scheme, host, ip string, port int, path string) (*fetched, error) {
	return p.fetchWith(ctx, http.MethodGet, scheme, host, ip, port, path, nil, nil)
}

// fetchWith is fetch with a method, extra headers and a body. The only non-GET request the
// prober makes is a read-only GraphQL introspection query.
func (p *Prober) fetchWith(ctx context.Context, method, scheme, host, ip string, port int, path string, hdr map[string]string, payload []byte) (*fetched, error) {
	return p.fetchFull(ctx, method, scheme, host, ip, port, path, hdr, payload, probeBody)
}

// fetchLimit is a GET that keeps up to limit bytes of the answer (scripts and source maps are larger than pages).
func (p *Prober) fetchLimit(ctx context.Context, scheme, host, ip string, port int, path string, limit int64) (*fetched, error) {
	return p.fetchFull(ctx, http.MethodGet, scheme, host, ip, port, path, nil, nil, limit)
}

func (p *Prober) fetchFull(ctx context.Context, method, scheme, host, ip string, port int, path string, hdr map[string]string, payload []byte, limit int64) (*fetched, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.dialer().DialContext(ctx, "tcp", p.addr(ip, port))
		},
		TLSClientConfig:       &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec // see handshake // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification, problem-based-packs.insecure-transport.go-stdlib.disallow-old-tls-versions.disallow-old-tls-versions -- the prober must reach old and misconfigured servers to report them
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   p.cfg.Timeout,
		ResponseHeaderTimeout: p.cfg.Timeout,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: p.cfg.Timeout + 2*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// A query string goes in RawQuery: in Path its "?" would be sent escaped (%3F) as part of the path.
	p0, query, _ := strings.Cut(path, "?")
	u := url.URL{Scheme: scheme, Host: host, Path: p0, RawQuery: query}
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		u.Host = net.JoinHostPort(host, fmt.Sprint(port))
	}
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "easm-agent/"+version+" (+defensive attack-surface monitoring)")
	req.Header.Set("Accept", "*/*")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return &fetched{Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func pageTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	if len(t) > 120 {
		t = t[:120]
	}
	return strings.ToValidUTF8(t, "")
}

// defaultPages are server "it works" pages that mean a service was installed and never set up.
var defaultPages = []struct{ Name, Needle string }{
	{"nginx welcome page", "Welcome to nginx!"},
	{"Apache default page", "Apache2 Ubuntu Default Page"},
	{"Apache default page", "Apache2 Debian Default Page"},
	{"Apache test page", "Test Page for the Apache HTTP Server"},
	{"Apache test page", "Test Page for the HTTP Server on"},
	{"IIS default page", "IIS Windows Server"},
	{"IIS default page", "Welcome to Internet Information Services"},
	{"Tomcat default page", "If you're seeing this, you've successfully installed Tomcat"},
	{"Apache \"It works!\" page", "<html><body><h1>It works!</h1>"},
	{"Plesk default page", "Web Server's Default Page"},
	{"cPanel default page", "Default Web Site Page"},
	{"LiteSpeed default page", "Congratulations! Your website is up and running"},
}

func detectDefaultPage(title string, body []byte) string {
	b := string(body)
	for _, d := range defaultPages {
		if strings.Contains(b, d.Needle) || strings.Contains(title, d.Needle) {
			return d.Name
		}
	}
	return ""
}

// sensitivePaths are files that should never be public. Each has a content check so a
// catch-all page that answers 200 for everything does not produce a finding.
var sensitivePaths = []struct {
	Path, Why, Severity string
	Test                func(b []byte, h http.Header) bool
}{
	{"/.git/HEAD", "a Git repository's HEAD file is readable, so source code and secrets can be downloaded", "high",
		func(b []byte, _ http.Header) bool {
			return strings.HasPrefix(strings.TrimSpace(string(b)), "ref: refs/")
		}},
	{"/.git/config", "a Git repository's configuration is readable, so source code and secrets can be downloaded", "high",
		func(b []byte, _ http.Header) bool {
			return strings.Contains(string(b), "[core]") && strings.Contains(string(b), "repositoryformatversion")
		}},
	{"/.env", "an environment file with settings and likely passwords or keys is readable", "high",
		func(b []byte, h http.Header) bool {
			return !strings.Contains(strings.ToLower(h.Get("Content-Type")), "html") && envFileRe.Match(b)
		}},
	{"/wp-config.php.bak", "a backup of the WordPress configuration, with database credentials, is readable", "high",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "DB_PASSWORD") }},
	{"/actuator/env", "a Spring Boot management endpoint shows the application's environment and configuration", "high",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), `"propertySources"`) }},
	{"/server-status", "the Apache status page is public and shows requests and clients", "medium",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "Apache Server Status") }},
	{"/phpinfo.php", "a PHP information page is public and shows the server's configuration", "medium",
		func(b []byte, _ http.Header) bool {
			return strings.Contains(string(b), "phpinfo()") || strings.Contains(string(b), "PHP Version")
		}},
	{"/.DS_Store", "a macOS folder index file is public and lists file names on the server", "low",
		func(b []byte, _ http.Header) bool { return len(b) > 8 && string(b[4:8]) == "Bud1" }},

	// Version-control metadata other than Git.
	{"/.svn/wc.db", "a Subversion working-copy database is readable, so file names and often source code can be recovered", "high",
		func(b []byte, _ http.Header) bool { return strings.HasPrefix(string(b), "SQLite format 3\x00") }},
	{"/.hg/requires", "a Mercurial repository is readable, so source code and history can be downloaded", "high",
		func(b []byte, h http.Header) bool { return notHTML(h) && strings.Contains(string(b), "revlogv1") }},
	// Credentials and configuration.
	{"/.htpasswd", "a web server password file is readable; its hashes can be cracked offline", "high",
		func(b []byte, h http.Header) bool { return notHTML(h) && htpasswdRe.Match(b) }},
	{"/.aws/credentials", "an AWS credentials file is readable", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), "aws_access_key_id")
		}},
	{"/.npmrc", "an npm configuration file with a registry access token is readable", "high",
		func(b []byte, h http.Header) bool { return notHTML(h) && strings.Contains(string(b), "_authToken") }},
	{"/sftp-config.json", "an editor's SFTP deployment settings, with the server password, are readable", "high", isSFTPConfig},
	{"/.vscode/sftp.json", "an editor's SFTP deployment settings, with the server password, are readable", "high", isSFTPConfig},
	{"/web.config", "the IIS/ASP.NET configuration file is readable and may hold connection strings and keys", "high",
		func(b []byte, h http.Header) bool { return notHTML(h) && strings.Contains(string(b), "<configuration") }},
	{"/docker-compose.yml", "a Docker Compose file is readable; it maps the services and often holds passwords", "medium",
		func(b []byte, h http.Header) bool {
			s := string(b)
			return notHTML(h) && strings.Contains(s, "services:") && (strings.Contains(s, "image:") || strings.Contains(s, "build:"))
		}},
	// Database dumps.
	{"/backup.sql", "a database dump is downloadable", "high", isSQLDump},
	{"/dump.sql", "a database dump is downloadable", "high", isSQLDump},
	// Other names for the same files, and credentials left by common tools.
	{"/.env.local", "an environment file with settings and likely passwords or keys is readable", "high", isEnvFile},
	{"/.env.production", "an environment file with settings and likely passwords or keys is readable", "high", isEnvFile},
	{"/.env.bak", "a backup of an environment file, with likely passwords or keys, is readable", "high", isEnvFile},
	{"/wp-config.php~", "a backup of the WordPress configuration, with database credentials, is readable", "high", isWPConfig},
	{"/wp-config.php.old", "a backup of the WordPress configuration, with database credentials, is readable", "high", isWPConfig},
	{"/.git-credentials", "a Git credentials file, with the password or token of a code host, is readable", "high",
		func(b []byte, h http.Header) bool { return notHTML(h) && gitCredRe.Match(b) }},
	{"/.docker/config.json", "a Docker configuration with registry credentials is readable", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), `"auths"`) && strings.Contains(string(b), `"auth"`)
		}},
	{"/.kube/config", "a Kubernetes configuration with cluster credentials is readable", "high",
		func(b []byte, h http.Header) bool {
			s := string(b)
			return notHTML(h) && strings.Contains(s, "clusters:") && strings.Contains(s, "users:") && strings.Contains(s, "server:")
		}},
	{"/id_rsa", "a private SSH key is readable", "high", isPrivateKey},
	{"/.ssh/id_rsa", "a private SSH key is readable", "high", isPrivateKey},
	{"/terraform.tfstate", "a Terraform state file is readable; it describes the infrastructure and often holds passwords and keys", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), `"terraform_version"`)
		}},
	{"/appsettings.json", "the ASP.NET Core settings file is readable and shows connection strings", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), `"ConnectionStrings"`)
		}},
	// Whole-site backups: only the first bytes are read.
	{"/backup.zip", "a backup archive is downloadable", "high", isArchive},
	{"/backup.tar.gz", "a backup archive is downloadable", "high", isArchive},
	// Logs and tools.
	{"/wp-content/debug.log", "the WordPress debug log is public and shows errors, paths and sometimes personal data", "medium",
		func(b []byte, h http.Header) bool { return notHTML(h) && phpLogRe.Match(b) }},
	{"/storage/logs/laravel.log", "the Laravel application log is public and shows errors, queries and sometimes passwords", "medium",
		func(b []byte, h http.Header) bool { return notHTML(h) && laravelLogRe.Match(b) }},
	{"/adminer.php", "the Adminer database tool is public, so anyone can try to sign in to the database", "medium",
		func(b []byte, _ http.Header) bool {
			return strings.Contains(string(b), "Adminer</title>") && strings.Contains(string(b), "auth[driver]")
		}},
	// The index only names the endpoints. The dump itself is never requested: making one stops the application for a while.
	{"/actuator", "a Spring Boot management index offers a dump of the application's memory (heapdump), which holds passwords and session data", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), `"_links"`) && strings.Contains(string(b), `/heapdump"`)
		}},
	// Diagnostics that leak internals.
	{"/metrics", "the application's internal metrics (Prometheus) are public and show its parts, versions and load", "low",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), "# HELP ") && strings.Contains(string(b), "# TYPE ")
		}},
	// Credentials and settings of newer tools.
	{"/.mcp.json", "the settings of an AI coding assistant are readable; they name internal tools and often hold API keys", "medium", isMCPConfig},
	{"/.cursor/mcp.json", "the settings of an AI coding assistant are readable; they name internal tools and often hold API keys", "medium", isMCPConfig},
	{"/.env.dev", "an environment file with settings and likely passwords or keys is readable", "high", isEnvFile},
	{"/.env.prod", "an environment file with settings and likely passwords or keys is readable", "high", isEnvFile},
	{"/serviceAccountKey.json", "a Google Cloud service account key is readable", "high", isGoogleKey},
	{"/credentials.json", "a Google Cloud service account key is readable", "high", isGoogleKey},
	{"/config/database.yml", "the Ruby on Rails database settings, often with the password, are readable", "high",
		func(b []byte, h http.Header) bool {
			return notHTML(h) && strings.Contains(string(b), "adapter:") && strings.Contains(string(b), "database:")
		}},
	{"/wp-json/wp/v2/users", "WordPress lists its authors' sign-in names, which helps attackers guess passwords", "low",
		func(b []byte, h http.Header) bool {
			s := strings.TrimSpace(string(b))
			return notHTML(h) && strings.HasPrefix(s, "[{") && strings.Contains(s, `"slug"`) && strings.Contains(s, `"avatar_urls"`)
		}},
	{"/info.php", "a PHP information page is public and shows the server's configuration", "medium",
		func(b []byte, _ http.Header) bool {
			return strings.Contains(string(b), "phpinfo()") || strings.Contains(string(b), "PHP Version")
		}},
	{"/server-info", "the Apache server-information page is public and shows modules and configuration", "medium",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "Apache Server Information") }},
	{"/elmah.axd", "the ASP.NET error log is public and shows stack traces, and sometimes cookies and request data", "medium",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "Error Log for") }},
	{"/trace.axd", "ASP.NET request tracing is public and shows request details, headers and session data", "medium",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "Application Trace") }},
	{"/debug/pprof/", "the Go profiling endpoint is public: it reveals internals and can be used to load the server", "medium",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), "Types of profiles available") }},
	// Cross-domain policy. (API descriptions are EASM-WEB-006, see schemaPaths.)
	{"/crossdomain.xml", "the Flash/Silverlight cross-domain policy allows any site to read responses as the visitor", "low",
		func(b []byte, _ http.Header) bool { return strings.Contains(string(b), `allow-access-from domain="*"`) }},
}

var (
	envFileRe    = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=.*$`)
	htpasswdRe   = regexp.MustCompile(`(?m)^[^:\s<>]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$|\$5\$|\$6\$)`)
	gitCredRe    = regexp.MustCompile(`(?m)^https?://[^\s:@/]+:[^\s@/]+@[^\s/]+`)
	privateKeyRe = regexp.MustCompile(`^\s*-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----`)
	phpLogRe     = regexp.MustCompile(`(?m)^\[[^\]\n]+\] PHP (Notice|Warning|Deprecated|Fatal error|Parse error)`)
	laravelLogRe = regexp.MustCompile(`(?m)^\[\d{4}-\d\d-\d\d[ T][^\]\n]*\] [a-zA-Z]+\.[A-Z]+: `)
	sqlDumpRe    = regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO)\s+[` + "`" + `"\w]`)
)

func isEnvFile(b []byte, h http.Header) bool { return notHTML(h) && envFileRe.Match(b) }

func isWPConfig(b []byte, _ http.Header) bool { return strings.Contains(string(b), "DB_PASSWORD") }

func isPrivateKey(b []byte, h http.Header) bool {
	return notHTML(h) && privateKeyRe.Match(b)
}

func isArchive(b []byte, h http.Header) bool {
	return notHTML(h) && (strings.HasPrefix(string(b), "PK\x03\x04") || strings.HasPrefix(string(b), "\x1f\x8b\x08"))
}

// notHTML is true for a response that is not an HTML page (a real file rather than an error or app page).
func notHTML(h http.Header) bool {
	return !strings.Contains(strings.ToLower(h.Get("Content-Type")), "html")
}

func isSFTPConfig(b []byte, h http.Header) bool {
	s := string(b)
	return notHTML(h) && strings.Contains(s, `"host"`) && strings.Contains(s, `"password"`)
}

func isSQLDump(b []byte, h http.Header) bool { return notHTML(h) && sqlDumpRe.Match(b) }

// unread notes a path that could not be read. The path is kept as finding keys have it.
func (wr *WebResult) unread(path string) {
	path, _, _ = strings.Cut(path, "?")
	wr.Unread = append(wr.Unread, path)
}

func isMCPConfig(b []byte, h http.Header) bool {
	return notHTML(h) && strings.Contains(string(b), `"mcpServers"`)
}

func isGoogleKey(b []byte, h http.Header) bool {
	return notHTML(h) && strings.Contains(string(b), `"service_account"`) && strings.Contains(string(b), `"private_key"`)
}

func isAPISpec(b []byte, h http.Header) bool {
	s := string(b)
	return strings.Contains(strings.ToLower(h.Get("Content-Type")), "json") &&
		(strings.Contains(s, `"swagger"`) || strings.Contains(s, `"openapi"`)) && strings.Contains(s, `"paths"`)
}

// probeWeb examines one web service.
func (p *Prober) probeWeb(ctx context.Context, host, ip string, port int, scheme string) *WebResult {
	wr := &WebResult{Host: host, IP: ip, Port: port, Scheme: scheme}
	if scheme == "https" {
		ti, err := p.tlsInfo(ctx, host, ip, port)
		if err != nil {
			wr.Err = "TLS: " + err.Error()
			return wr
		}
		wr.TLS, wr.TLSChecked = ti, true
	}
	root, err := p.fetch(ctx, scheme, host, ip, port, "/")
	if err != nil {
		wr.Err = err.Error()
		return wr
	}
	wr.Reached = true
	wr.Status = root.Status
	wr.Server = truncate(root.Header.Get("Server"), 80)
	wr.Powered = truncate(root.Header.Get("X-Powered-By"), 80)
	wr.Location = truncate(root.Header.Get("Location"), 200)
	wr.HSTS = root.Header.Get("Strict-Transport-Security") != ""
	wr.Title = pageTitle(root.Body)
	wr.DefaultPg = detectDefaultPage(wr.Title, root.Body)
	wr.Listing = strings.Contains(string(root.Body), "<title>Index of /") || strings.Contains(string(root.Body), "<h1>Index of /")
	if wr.Listing {
		wr.ListingBig = riskyListed(root.Body)
	}
	sum := sha256.Sum256(root.Body)
	wr.BodyHash = fmt.Sprintf("%x", sum[:8])
	wr.rootBody = root.Body
	wr.Portals = portalsOnPage(root.Status, root.Header, root.Body)
	wr.Cookies = insecureCookies(root.Header, scheme == "https")
	wr.RootJSON = jsonShape(root.Header, root.Body)
	if root.Status == http.StatusTooManyRequests || root.Status >= 500 {
		wr.unread("/")
	}
	if root.Status >= 200 && root.Status < 300 && strings.Contains(strings.ToLower(root.Header.Get("Content-Type")), "html") {
		wr.NoHeaders, wr.NoFrameOpt = missingHeaders(root.Header)
		wr.Scripts = scriptHosts(root.Body, host)
		js := append(jsInPage(root.Body), p.retire.inPage(root.Body)...)
		if p.cfg.Buckets || p.cfg.Paths {
			for i, a := range p.pageAssets(ctx, wr, root.Body) {
				if i > 0 { // the first is the page itself
					js = append(append(js, jsInScript(a.Body, a.Where)...), p.retire.inScript(a.Body, a.Where)...)
				}
				if p.cfg.Buckets {
					wr.Storage = append(wr.Storage, pageStorage(a.Body, a.Where)...)
				}
				if p.cfg.Paths {
					wr.Secrets = append(wr.Secrets, pageSecrets(a.Body, a.Where)...)
				}
			}
		}
		wr.OldJS = vulnerableJS(js)
		wr.OldJS = append(wr.OldJS, p.retire.problems(js, wr.OldJS)...)
	}
	if d := versionHeaders(root.Header); d != "" {
		wr.Debug = append(wr.Debug, PathHit{Path: "/", Why: d, Severity: "low"})
	}
	p.checkCORS(ctx, wr, scheme, host, ip, port)
	if p.cfg.Services {
		p.checkAI(ctx, wr)
	}
	if p.cfg.Paths {
		p.checkSchemas(ctx, wr, scheme, host, ip, port)
		p.checkDebug(ctx, wr, scheme, host, ip, port)
		for _, sp := range sensitivePaths {
			if ctx.Err() != nil {
				break
			}
			r, err := p.fetch(ctx, scheme, host, ip, port, sp.Path)
			if err != nil || r.Status == http.StatusTooManyRequests || r.Status >= 500 {
				wr.unread(sp.Path)
				continue
			}
			if r.Status != http.StatusOK {
				continue
			}
			if s := sha256.Sum256(r.Body); fmt.Sprintf("%x", s[:8]) == wr.BodyHash {
				continue // same page as "/": a catch-all, not the file
			}
			if sp.Test(r.Body, r.Header) {
				wr.Hits = append(wr.Hits, PathHit{Path: sp.Path, Why: sp.Why, Severity: sp.Severity})
			}
		}
		found := map[string]bool{}
		for _, ph := range wr.Portals {
			found[ph.Name] = true
		}
		for _, sig := range portalSigs {
			if sig.Path == "" || found[sig.Name] || ctx.Err() != nil {
				continue
			}
			r, err := p.fetch(ctx, scheme, host, ip, port, sig.Path)
			if err != nil {
				continue
			}
			if s := sha256.Sum256(r.Body); r.Status == http.StatusOK && fmt.Sprintf("%x", s[:8]) == wr.BodyHash {
				continue // a catch-all answering every path with the home page
			}
			if matchPortal(sig, r.Status, r.Header, r.Body) {
				found[sig.Name] = true
				wr.Portals = append(wr.Portals, PortalHit{Name: sig.Name, Category: sig.Category, Severity: sig.Severity, Path: sig.Path})
			}
		}
	}
	return wr
}

// securityTxt checks for the RFC 9116 security.txt that tells researchers how to
// report a vulnerability: "present", "missing", or "" when the site could not be asked.
func (p *Prober) securityTxt(ctx context.Context, host, ip string) string {
	r, err := p.fetch(ctx, "https", host, ip, 443, "/.well-known/security.txt")
	if err != nil {
		return ""
	}
	if r.Status == http.StatusOK && notHTML(r.Header) && strings.Contains(strings.ToLower(string(r.Body)), "contact:") {
		return "present"
	}
	if r.Status >= 500 {
		return ""
	}
	return "missing"
}

// ---------------------------------------------------------------- cloud storage

// BucketResult is what a storage check found.
type BucketResult struct {
	Provider, Name string
	Public         bool   // anyone can list the contents
	Missing        bool   // the bucket does not exist: anyone could create it and serve content under this name
	Checked        bool   // the provider answered, so a clean result means something
	Empty          bool   // a readable Firebase database that holds nothing yet
	Via            string // the page or script that links to it ("" = found in DNS)
}

// checkBucket asks the provider about a bucket (or database) without credentials.
func (p *Prober) checkBucket(ctx context.Context, provider, name string) BucketResult {
	br := BucketResult{Provider: provider, Name: name}
	u := p.storageListURL(provider, name)
	if u == "" {
		return br
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return br
	}
	req.Header.Set("User-Agent", "easm-agent/"+version+" (+defensive attack-surface monitoring)")
	cl := &http.Client{Timeout: p.cfg.Timeout + 2*time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		return p.dialer().DialContext(ctx, n, a)
	}, TLSClientConfig: &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return br
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeBody))
	classifyStorage(&br, resp.StatusCode, string(body))
	return br
}

// addr is where to connect for an address and port.
func (p *Prober) addr(ip string, port int) string {
	if p.to != nil {
		return p.to(ip, port)
	}
	return net.JoinHostPort(ip, fmt.Sprint(port))
}
