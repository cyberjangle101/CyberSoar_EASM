package main

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxOrgName is the longest organisation name accepted for the report header.
const maxOrgName = 120

// Settings are the global, GUI-editable options. They are stored as JSON in the
// database; missing fields fall back to DefaultSettings so upgrades are safe.
// The SMTP password is stored separately, encrypted (see Vault).
type Settings struct {
	// Scheduling
	IntervalMinutes      int
	JitterMinutes        int
	TargetTimeoutMinutes int
	EventRetentionDays   int

	// Days to fix a finding of each severity, 0 = no target. Past it the finding is overdue,
	// unless it has its own due date (fixtime.go).
	FixDaysHigh   int
	FixDaysMedium int
	FixDaysLow    int

	ConcurrentScans int // domains scanned at the same time

	// Alerting
	AlertMinEvents         int
	AlertImmediateSeverity string
	AlertMaxRows           int
	AlertBaselineSummary   bool
	AlertCerts             bool
	AlertRemovals          bool // tell me when records, hosts, ports or findings disappear
	Require2FA             bool // local accounts must use two-factor sign-in (directory accounts use the directory's own MFA)
	RemovalMisses          int  // consecutive scans a record must be missing before it counts as removed
	AlertTXT               bool
	PublicURL              string

	// OrgName is the organisation the reports are prepared for, shown at the top of every report.
	OrgName string

	// UpdateCheck asks GitHub once a day whether a newer release exists (it only tells
	// administrators; installing is always their decision).
	UpdateCheck bool
	// UpdateAutoInstall lets the daily check install a newer release by itself (after a
	// backup). It takes effect at the next restart; off by default.
	UpdateAutoInstall bool

	// MCPEnabled lets AI assistants connect to /mcp with an API token (Settings → AI
	// assistants). Off refuses every MCP request; the REST API is not affected.
	MCPEnabled bool

	// AI assistant (optional): an OpenAI-compatible chat endpoint used to summarise
	// findings and answer questions about the stored data. It only ever reads.
	// AIMode: "" (off), "server" (AIBaseURL, a base such as http://127.0.0.1:11434/v1)
	// or "managed" (the agent runs a small local model itself; nothing to install).
	AIMode    string
	AIBaseURL string
	AIModel   string
	// The managed local model (AIMode "managed"). When empty, the model pinned
	// into this build is used; an administrator may point it at another GGUF file.
	AIManagedModelURL string
	AIManagedModelSHA string

	// Reporting digest email
	DigestFrequency string // off | daily | weekly
	DigestHour      int    // 0-23, server local time

	// Passive sources
	CrtShEnabled           bool
	CrtShTimeoutSeconds    int
	CrtShMaxAttempts       int
	HackerTargetEnabled    bool
	OTXEnabled             bool
	AnubisEnabled          bool
	CertSpotterEnabled     bool // second Certificate Transparency search (no key)
	URLScanEnabled         bool // names in public urlscan.io scans (no key)
	WaybackEnabled         bool // names in Wayback Machine archived URLs (no key; slow)
	THCEnabled             bool // names in the ip.thc.org dataset (no key)
	SubdomainCenterEnabled bool // names from api.subdomain.center (no key)
	CommonCrawlEnabled     bool // hosts in the Common Crawl web index (no key)
	RapidDNSEnabled        bool // names from the RapidDNS page (no key; HTML)
	ThreatMinerEnabled     bool // names from ThreatMiner passive DNS (no key)

	// DNS
	DNSResolvers      []string
	DNSWorkers        int
	DNSQPS            int
	DNSTimeoutSeconds int
	DNSRetries        int
	DNSOverHTTPS      bool // fall back to DNS-over-HTTPS (Google, Cloudflare) when port 53 is blocked

	// ASN mapping
	ASNEnabled         bool
	ASNBGPViewFallback bool

	// Exposure intelligence (third-party services that receive your IPs / domain names)
	InternetDBEnabled   bool
	RDAPEnabled         bool
	ISCEnabled          bool // SANS Internet Storm Center attack reports per address (no key)
	EPSSEnabled         bool // FIRST exploit-prediction scores for CVEs (no key)
	KEVEnabled          bool // CISA Known Exploited Vulnerabilities catalogue (download)
	TorExitEnabled      bool // Tor Project exit-node list (download)
	CloudRangesEnabled  bool // cloud and CDN providers' published IP ranges (downloads)
	TakeoverFeedEnabled bool // can-i-take-over-xyz takeover fingerprints (download)
	FeodoEnabled        bool // Feodo Tracker command-and-control servers (download)
	DROPEnabled         bool // Spamhaus DROP criminal networks (download)
	IPsumEnabled        bool // IPsum blacklist counts (download)
	RansomwareEnabled   bool // RansomLook leak-site posts (download)
	OpenPhishEnabled    bool // OpenPhish phishing pages (download; non-commercial terms, off by default)
	HudsonRockEnabled   bool // Hudson Rock infostealer lookups (sends the domain)
	BadDomainsEnabled   bool // HaGeZi Threat Intelligence Feeds (download)
	C2IntelEnabled      bool // C2IntelFeeds Cobalt Strike servers (download; non-commercial terms, off by default)
	ExploitsEnabled     bool // Metasploit and Nuclei lists of CVEs with a public tool (downloads)
	RetireJSEnabled     bool // Retire.js rules for vulnerable JavaScript libraries (download)
	RPKIEnabled         bool // route origin validation through RIPEstat (sends network blocks)
	ShodanEnabled       bool
	ShodanDomainLookup  bool
	CensysEnabled       bool
	CensysOrgID         string
	VirusTotalEnabled   bool
	HIBPEnabled         bool // leaked-credential check (Have I Been Pwned)
	GitHubEnabled       bool // code-repository exposure check
	EnrichMaxIPs        int

	// Active checks (connect to your own servers)
	ActiveChecks         bool
	ActiveForeign        bool // also probe addresses outside the expected ownership
	LookalikeEnabled     bool // look for registered look-alike domains
	LookalikeMax         int
	LookalikeProbe       bool // visit look-alike web sites to compare them with yours (contacts them)
	DependencyConfusion  bool // check package names your sites reveal against npm and PyPI
	DNSBLEnabled         bool // look up your mail and web addresses on spam blocklists
	RelatedEnabled       bool // suggest related domains from shared certificates
	ReverseIPEnabled     bool // suggest domains on the same addresses
	ActivePaths          bool // look for exposed files such as .git and .env
	ActiveBuckets        bool // check cloud storage that names point to
	ActiveServices       bool // check network services: datastores, zone transfer, open resolver, NTLM, TLS ciphers, cloud endpoints
	ActiveSNMP           bool // try the default SNMP communities public and private (a password guess, so it has its own switch)
	ActiveMaxHosts       int
	ActiveTimeoutSeconds int
	ActiveConcurrency    int
	Screenshots          bool
	ScreenshotMax        int
	ChromePath           string

	// Brand watch (brandwatch.go), part of the look-alike check.
	LookalikeBrandCT    bool     // certificates for names containing a brand word
	LookalikeBrandWords []string // brand words besides each domain's own name
	NRDFeedURL          string   // a newly registered domains feed the organisation is licensed for

	ArchiveExposureEnabled bool // files from your hosts kept by the Wayback Machine (passive)

	// SMTP
	SMTPEnabled            bool
	SMTPHost               string
	SMTPPort               int
	SMTPSecurity           string // starttls | tls | none
	SMTPUsername           string
	SMTPFrom               string
	SMTPTo                 []string
	SMTPSubjectPrefix      string
	SMTPInsecureSkipVerify bool
}

// optionalChecks are the checks that need no key but were off on installations before 1.9.26.
func (s *Settings) optionalChecks() []*bool {
	return []*bool{&s.WaybackEnabled, &s.RapidDNSEnabled, &s.HudsonRockEnabled, &s.ActiveChecks, &s.ActiveSNMP, &s.LookalikeEnabled, &s.LookalikeProbe,
		&s.DependencyConfusion, &s.DNSBLEnabled, &s.ReverseIPEnabled, &s.ArchiveExposureEnabled}
}

func (s *Settings) setOptionalChecks(on bool) {
	for _, p := range s.optionalChecks() {
		*p = on
	}
}

// keylessChecks are all the checks that need no key, apart from the ones left off on purpose.
func (s *Settings) keylessChecks() []*bool {
	return append(s.optionalChecks(), &s.CrtShEnabled, &s.HackerTargetEnabled, &s.CertSpotterEnabled, &s.URLScanEnabled, &s.THCEnabled,
		&s.SubdomainCenterEnabled, &s.CommonCrawlEnabled, &s.ThreatMinerEnabled, &s.RelatedEnabled, &s.ASNEnabled, &s.InternetDBEnabled, &s.RDAPEnabled,
		&s.ISCEnabled, &s.EPSSEnabled, &s.KEVEnabled, &s.TorExitEnabled, &s.CloudRangesEnabled, &s.TakeoverFeedEnabled, &s.FeodoEnabled, &s.DROPEnabled,
		&s.IPsumEnabled, &s.RansomwareEnabled, &s.BadDomainsEnabled, &s.ExploitsEnabled, &s.RetireJSEnabled, &s.RPKIEnabled,
		&s.ActivePaths, &s.ActiveBuckets, &s.ActiveServices)
}

func (s *Settings) switchOnKeyless() {
	for _, p := range s.keylessChecks() {
		*p = true
	}
}

// AllKeyless reports whether every check that needs no key is on.
func (s Settings) AllKeyless() bool {
	for _, p := range s.keylessChecks() {
		if !*p {
			return false
		}
	}
	return true
}

// earlierDefaults are the factory defaults before 1.9.26. They fill in for an installation of an
// earlier release that never saved its settings, or whose saved settings lack a field, so that an
// upgrade never starts probing hosts, or demands a second factor, on its own.
func earlierDefaults() Settings {
	s := DefaultSettings()
	s.setOptionalChecks(false)
	s.Require2FA, s.MCPEnabled = false, true
	return s
}

// DefaultSettings returns the factory defaults of a new installation: every check that needs no key
// is on. Off on purpose: ActiveForeign (other people's systems), OpenPhish and C2IntelFeeds (their
// terms rule out commercial use), Anubis (it refuses the agent) and screenshots (they run a browser
// on whatever a page serves).
func DefaultSettings() Settings {
	s := Settings{
		IntervalMinutes:      360,
		JitterMinutes:        5,
		TargetTimeoutMinutes: 45,
		EventRetentionDays:   90,
		ConcurrentScans:      2,

		UpdateCheck: true,
		Require2FA:  true,
		MCPEnabled:  false, // one less way in until someone wants it
		AIBaseURL:   "http://127.0.0.1:11434/v1",

		AlertMinEvents:         1,
		AlertImmediateSeverity: "high",
		AlertMaxRows:           500,
		AlertBaselineSummary:   true,
		AlertCerts:             true,
		AlertRemovals:          true,
		RemovalMisses:          3,
		LookalikeMax:           300,
		LookalikeBrandCT:       true, // only runs when the look-alike check is on
		RelatedEnabled:         true,

		DigestFrequency: "weekly",
		DigestHour:      8,

		CrtShEnabled:           true,
		CrtShTimeoutSeconds:    120,
		CrtShMaxAttempts:       5,
		HackerTargetEnabled:    true,
		OTXEnabled:             false, // needs a free API key since OTX closed anonymous passive DNS
		AnubisEnabled:          false, // jonlu.ca sits behind a Cloudflare bot challenge that refuses non-browser clients
		CertSpotterEnabled:     true,
		URLScanEnabled:         true,
		THCEnabled:             true,
		SubdomainCenterEnabled: true,
		CommonCrawlEnabled:     true,
		ThreatMinerEnabled:     true,

		DNSResolvers:      []string{"1.1.1.1:53", "8.8.8.8:53"},
		DNSWorkers:        20,
		DNSQPS:            50,
		DNSTimeoutSeconds: 4,
		DNSRetries:        2,
		DNSOverHTTPS:      true,

		ASNEnabled:         true,
		ASNBGPViewFallback: true,

		InternetDBEnabled:   true,
		RDAPEnabled:         true,
		ISCEnabled:          true,
		EPSSEnabled:         true,
		KEVEnabled:          true,
		TorExitEnabled:      true,
		CloudRangesEnabled:  true,
		TakeoverFeedEnabled: true,
		FeodoEnabled:        true,
		DROPEnabled:         true,
		IPsumEnabled:        true,
		RansomwareEnabled:   true,
		BadDomainsEnabled:   true,
		ExploitsEnabled:     true,
		RetireJSEnabled:     true,
		RPKIEnabled:         true,
		EnrichMaxIPs:        250,

		ActivePaths:          true,
		ActiveBuckets:        true,
		ActiveServices:       true,
		ActiveMaxHosts:       300,
		ActiveTimeoutSeconds: 8,
		ActiveConcurrency:    6,
		ScreenshotMax:        30,

		SMTPSecurity:      "starttls",
		SMTPSubjectPrefix: "[EASM]",
	}
	s.setOptionalChecks(true)
	return s
}

func between(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
	}
	return nil
}

// Normalize validates and canonicalises the settings in place.
func (s *Settings) Normalize() error {
	checks := []error{
		between("Default scan interval (minutes)", s.IntervalMinutes, 15, 60*24*30),
		between("Jitter (minutes)", s.JitterMinutes, 0, 240),
		between("Per-target timeout (minutes)", s.TargetTimeoutMinutes, 1, 24*60),
		between("Concurrent domain scans", s.ConcurrentScans, 1, 8),
		between("Event retention (days)", s.EventRetentionDays, 1, 3650),
		between("Days to fix high-severity findings", s.FixDaysHigh, 0, 3650),
		between("Days to fix medium-severity findings", s.FixDaysMedium, 0, 3650),
		between("Days to fix low-severity findings", s.FixDaysLow, 0, 3650),
		between("Alert threshold (events)", s.AlertMinEvents, 1, 10000),
		between("Max rows per email", s.AlertMaxRows, 10, 5000),
		between("Scans before something counts as removed", s.RemovalMisses, 1, 10),
		between("Active checks: hosts per scan", s.ActiveMaxHosts, 1, 5000),
		between("Active checks: timeout", s.ActiveTimeoutSeconds, 2, 60),
		between("Active checks: parallel probes", s.ActiveConcurrency, 1, 32),
		between("Look-alike variations per scan", s.LookalikeMax, 10, 2000),
		between("Screenshots per scan", s.ScreenshotMax, 1, 200),
		between("Digest hour", s.DigestHour, 0, 23),
		between("crt.sh timeout (seconds)", s.CrtShTimeoutSeconds, 10, 600),
		between("crt.sh attempts", s.CrtShMaxAttempts, 1, 10),
		between("DNS workers", s.DNSWorkers, 1, 200),
		between("DNS queries per second", s.DNSQPS, 1, 5000),
		between("DNS timeout (seconds)", s.DNSTimeoutSeconds, 1, 30),
		between("DNS retries", s.DNSRetries, 0, 5),
		between("Max IPs looked up per scan", s.EnrichMaxIPs, 1, 5000),
	}
	s.ChromePath = strings.TrimSpace(s.ChromePath)
	if len(s.ChromePath) > 500 || strings.ContainsFunc(s.ChromePath, func(r rune) bool { return r < 32 }) {
		return errors.New("the browser path is not valid")
	}
	words := s.LookalikeBrandWords[:0:0]
	for _, w := range s.LookalikeBrandWords {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		if len(strings.ReplaceAll(w, "-", "")) < brandMinWord || !validLabel(w) {
			return fmt.Errorf("brand word %q: use letters, digits and hyphens, at least %d letters or digits", clip(w, 40), brandMinWord)
		}
		words = append(words, w)
	}
	if len(words) > 50 {
		return errors.New("at most 50 brand words")
	}
	s.LookalikeBrandWords = words
	s.NRDFeedURL = strings.TrimSpace(s.NRDFeedURL)
	if s.NRDFeedURL != "" {
		if u, err := url.Parse(s.NRDFeedURL); err != nil || u.Scheme != "https" || u.Host == "" || len(s.NRDFeedURL) > 1000 {
			return errors.New("the newly registered domains feed must be an https:// address")
		}
	}
	for _, e := range checks {
		if e != nil {
			return e
		}
	}
	s.AlertImmediateSeverity = strings.ToLower(s.AlertImmediateSeverity)
	if _, ok := severityRank[s.AlertImmediateSeverity]; !ok {
		return errors.New("Immediate-alert severity must be info, low, medium or high") //nolint:staticcheck // shown verbatim in the settings form
	}
	s.DigestFrequency = strings.ToLower(s.DigestFrequency)
	switch s.DigestFrequency {
	case "off", "daily", "weekly":
	default:
		return errors.New("Digest frequency must be off, daily or weekly") //nolint:staticcheck // shown verbatim in the settings form
	}

	s.OrgName = strings.Join(strings.Fields(s.OrgName), " ")
	if utf8.RuneCountInString(s.OrgName) > maxOrgName {
		return fmt.Errorf("Organisation name: at most %d characters", maxOrgName) //nolint:staticcheck // shown verbatim in the settings form
	}
	for _, c := range s.OrgName {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) { // Cf: bidi overrides could disguise the name in a report
			return errors.New("Organisation name contains a control or formatting character") //nolint:staticcheck // shown verbatim in the settings form
		}
	}
	if s.PublicURL = strings.TrimSpace(s.PublicURL); s.PublicURL != "" {
		u, err := url.Parse(s.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("Dashboard URL must be a full http(s) URL") //nolint:staticcheck // shown verbatim in the settings form
		}
		s.PublicURL = strings.TrimRight(s.PublicURL, "/")
	}

	if len(s.DNSResolvers) == 0 {
		return errors.New("At least one DNS resolver is required") //nolint:staticcheck // shown verbatim in the settings form
	}
	res := make([]string, 0, len(s.DNSResolvers))
	for _, r := range s.DNSResolvers {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(r); err != nil {
			r = net.JoinHostPort(strings.Trim(r, "[]"), "53")
		}
		host, port, err := net.SplitHostPort(r)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("DNS resolver %q must be an IP address (optionally with :port)", r)
		}
		if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
			return fmt.Errorf("DNS resolver %q: the port must be a number between 1 and 65535", r)
		}
		res = append(res, r)
	}
	if len(res) == 0 {
		return errors.New("At least one DNS resolver is required") //nolint:staticcheck // shown verbatim in the settings form
	}
	s.DNSResolvers = res

	s.CensysOrgID = strings.TrimSpace(s.CensysOrgID)
	if len(s.CensysOrgID) > 64 || strings.ContainsAny(s.CensysOrgID, " \r\n\t&?#/") {
		return errors.New("Censys organisation ID must be a single token (letters, digits and dashes)") //nolint:staticcheck // shown verbatim in the settings form
	}

	s.SMTPSecurity = strings.ToLower(s.SMTPSecurity)
	switch s.SMTPSecurity {
	case "starttls", "tls", "none":
	default:
		return errors.New("SMTP security must be starttls, tls or none")
	}
	s.SMTPHost = strings.TrimSpace(s.SMTPHost)
	s.SMTPFrom = strings.TrimSpace(s.SMTPFrom)
	s.SMTPUsername = strings.TrimSpace(s.SMTPUsername)
	if s.SMTPPort == 0 {
		s.SMTPPort = map[string]int{"starttls": 587, "tls": 465, "none": 25}[s.SMTPSecurity]
	}
	if err := between("SMTP port", s.SMTPPort, 1, 65535); err != nil {
		return err
	}
	if strings.ContainsAny(s.SMTPSubjectPrefix, "\r\n") || len(s.SMTPSubjectPrefix) > 40 {
		return errors.New("Subject prefix must be one short line") //nolint:staticcheck // shown verbatim in the settings form
	}
	if s.SMTPEnabled {
		if s.SMTPHost == "" {
			return errors.New("SMTP host is required")
		}
		if _, err := mail.ParseAddress(s.SMTPFrom); err != nil {
			return fmt.Errorf("SMTP From address: %w", err)
		}
		if len(s.SMTPTo) == 0 {
			return errors.New("At least one alert recipient is required") //nolint:staticcheck // shown verbatim in the settings form
		}
	}
	for _, r := range s.SMTPTo {
		if _, err := mail.ParseAddress(r); err != nil {
			return fmt.Errorf("Recipient %q: %w", r, err) //nolint:staticcheck // shown verbatim in the settings form
		}
	}
	// AI assistant: the address is validated even while off, so a typo is caught when saved.
	s.AIMode = strings.ToLower(strings.TrimSpace(s.AIMode))
	switch s.AIMode {
	case "", "server", "managed":
	default:
		return errors.New(`AI assistant: the mode must be off, "server" or "managed"`)
	}
	s.AIBaseURL = strings.TrimSpace(s.AIBaseURL)
	s.AIModel = strings.TrimSpace(s.AIModel)
	if s.AIBaseURL != "" {
		if _, err := aiEndpoint(s.AIBaseURL); err != nil {
			return fmt.Errorf("AI assistant address: %w", err)
		}
	}
	if s.AIMode == "server" {
		switch {
		case s.AIBaseURL == "":
			return errors.New("AI assistant: enter the model server address (for example http://127.0.0.1:11434/v1)")
		case s.AIModel == "":
			return errors.New("AI assistant: enter the model name (the server lists them, for example ollama list)")
		}
	}
	s.AIManagedModelURL = strings.TrimSpace(s.AIManagedModelURL)
	s.AIManagedModelSHA = strings.ToLower(strings.TrimSpace(s.AIManagedModelSHA))
	if (s.AIManagedModelURL == "") != (s.AIManagedModelSHA == "") {
		return errors.New("AI assistant: give both the local model address and its SHA-256, or neither")
	}
	if s.AIManagedModelURL != "" {
		u, err := url.Parse(s.AIManagedModelURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("AI assistant: the local model address must be an https address")
		}
		if len(s.AIManagedModelSHA) != 64 || strings.Trim(s.AIManagedModelSHA, "0123456789abcdef") != "" {
			return errors.New("AI assistant: the local model SHA-256 must be 64 hex characters")
		}
	}
	return nil
}

// Runtime converts the settings into the Config used by one scan.
func (s Settings) Runtime(smtpPassword string) *Config {
	return s.RuntimeWith(Secrets{SMTP: smtpPassword})
}

// RuntimeWith converts the saved settings plus decrypted secrets into the Config used by a scan.
func (s Settings) RuntimeWith(sec Secrets) *Config {
	smtpPassword := sec.SMTP
	c := &Config{
		Schedule: ScheduleCfg{
			Interval:      time.Duration(s.IntervalMinutes) * time.Minute,
			Jitter:        time.Duration(s.JitterMinutes) * time.Minute,
			TargetTimeout: time.Duration(s.TargetTimeoutMinutes) * time.Minute,
		},
		Sources: SourcesCfg{
			CrtSh: CrtShCfg{
				Enabled: s.CrtShEnabled, Timeout: time.Duration(s.CrtShTimeoutSeconds) * time.Second,
				MaxAttempts: s.CrtShMaxAttempts, BaseBackoff: 5 * time.Second, MaxBackoff: 2 * time.Minute,
			},
			HackerTarget:    Toggle{s.HackerTargetEnabled},
			Anubis:          Toggle{s.AnubisEnabled},
			CertSpotter:     Toggle{s.CertSpotterEnabled},
			URLScan:         Toggle{s.URLScanEnabled},
			Wayback:         Toggle{s.WaybackEnabled},
			THC:             Toggle{s.THCEnabled},
			SubdomainCenter: Toggle{s.SubdomainCenterEnabled},
			CommonCrawl:     Toggle{s.CommonCrawlEnabled},
			RapidDNS:        Toggle{s.RapidDNSEnabled},
			ThreatMiner:     Toggle{s.ThreatMinerEnabled},
			UserAgent:       "easm-agent/" + version + " (+defensive attack-surface monitoring)",
		},
		DNS: DNSCfg{
			Resolvers: s.DNSResolvers, Workers: s.DNSWorkers, QPS: s.DNSQPS,
			Timeout: time.Duration(s.DNSTimeoutSeconds) * time.Second, Retries: s.DNSRetries,
		},
		ASN: ASNCfg{Enabled: s.ASNEnabled, BGPViewFallback: s.ASNBGPViewFallback, CacheTTL: 7 * 24 * time.Hour},
		Alerts: AlertsCfg{
			MinEvents: s.AlertMinEvents, ImmediateSeverity: s.AlertImmediateSeverity, MaxRows: s.AlertMaxRows,
			SendBaselineSummary: s.AlertBaselineSummary, Certs: s.AlertCerts, TXT: s.AlertTXT, Removals: s.AlertRemovals, RemovalMisses: s.RemovalMisses,
		},
		SMTP: SMTPCfg{
			Enabled: s.SMTPEnabled, Host: s.SMTPHost, Port: s.SMTPPort, Security: s.SMTPSecurity,
			Username: s.SMTPUsername, Password: smtpPassword, From: s.SMTPFrom, To: s.SMTPTo,
			SubjectPrefix: s.SMTPSubjectPrefix, Timeout: 30 * time.Second, InsecureSkipVerify: s.SMTPInsecureSkipVerify,
		},
		Active: ActiveCfg{Enabled: s.ActiveChecks, Foreign: s.ActiveForeign, Paths: s.ActivePaths, Buckets: s.ActiveBuckets,
			Services: s.ActiveServices, SNMP: s.ActiveSNMP,
			Shots: s.Screenshots, MaxShots: s.ScreenshotMax, ChromePath: s.ChromePath, MaxHosts: s.ActiveMaxHosts,
			Concurrency: s.ActiveConcurrency, Timeout: time.Duration(s.ActiveTimeoutSeconds) * time.Second},
		Discover: DiscoverCfg{Lookalikes: s.LookalikeEnabled, LookalikeMax: s.LookalikeMax, Related: s.RelatedEnabled, ReverseIP: s.ReverseIPEnabled,
			LookalikeProbe: s.LookalikeEnabled && s.LookalikeProbe, DependencyConfusion: s.DependencyConfusion, DNSBL: s.DNSBLEnabled,
			BrandCT: s.LookalikeEnabled && s.LookalikeBrandCT, BrandWords: s.LookalikeBrandWords, ArchiveExposure: s.ArchiveExposureEnabled},
		RetentionDays: s.EventRetentionDays,
		PublicURL:     s.PublicURL,
	}
	c.Sources.OTX.Enabled, c.Sources.OTX.Key = s.OTXEnabled && sec.OTX != "", sec.OTX
	if s.LookalikeEnabled && s.NRDFeedURL != "" {
		c.Discover.NRDFeedURL, c.Discover.NRDFeedKey = s.NRDFeedURL, sec.NRDFeed
	}
	in := &c.Intel
	in.InternetDB, in.RDAP = s.InternetDBEnabled, s.RDAPEnabled
	in.ISC, in.EPSS, in.KEV, in.TorExits, in.Cloud, in.Takeover = s.ISCEnabled, s.EPSSEnabled, s.KEVEnabled, s.TorExitEnabled, s.CloudRangesEnabled, s.TakeoverFeedEnabled
	in.Domains, in.C2Intel, in.Exploits, in.RetireJS, in.RPKI = s.BadDomainsEnabled, s.C2IntelEnabled, s.ExploitsEnabled, s.RetireJSEnabled, s.RPKIEnabled
	in.Feodo, in.DROP, in.IPsum, in.OpenPhish, in.Ransomware, in.HudsonRock = s.FeodoEnabled, s.DROPEnabled, s.IPsumEnabled, s.OpenPhishEnabled, s.RansomwareEnabled, s.HudsonRockEnabled
	if s.DNSOverHTTPS {
		c.DNS.DoHFallback = dohFallbacks
	}
	in.Shodan.Enabled, in.Shodan.Key, in.Shodan.DomainLookup = s.ShodanEnabled && sec.Shodan != "", sec.Shodan, s.ShodanDomainLookup
	in.Censys.Enabled, in.Censys.Token, in.Censys.OrgID = s.CensysEnabled && sec.Censys != "", sec.Censys, s.CensysOrgID
	in.VirusTotal.Enabled, in.VirusTotal.Key = s.VirusTotalEnabled && sec.VirusTotal != "", sec.VirusTotal
	in.HIBP.Enabled, in.HIBP.Key = s.HIBPEnabled && sec.HIBP != "", sec.HIBP
	in.GitHub.Enabled, in.GitHub.Key = s.GitHubEnabled && sec.GitHub != "", sec.GitHub
	in.MaxIPs, in.CacheTTL = s.EnrichMaxIPs, 24*time.Hour
	return c
}

// dohFallbacks are the DNS-over-HTTPS servers asked when a configured resolver cannot be reached.
var dohFallbacks = []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"}
