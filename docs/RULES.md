# EASM Agent detection rules

This is every check the EASM Agent runs against a monitored domain: the finding it raises, its rule ID, how the evidence is collected, how severe it is and exactly what triggers it, followed by the detection tables (paths, products, ports, platforms and signatures) the rules use.

> Generated from the source code (`rules.go`, `catalog.go` and the detection tables) by `rules_doc_test.go`. Do not edit by hand: after changing a rule, run `EASM_UPDATE_RULES=1 go test -run TestRulesReference .`. The test fails when this file and the code disagree.

## How findings are produced

* **Passive checks** read public DNS, registration data (RDAP) and public sources. They send nothing to the organisation's own servers.
* **Active checks** connect to the organisation's own web servers and are off unless switched on (Settings → Active checks, or the first-scan option when a domain is added). They use read-only `GET` requests and TLS handshakes, follow no redirects, connect only to public routable addresses, and by default only to addresses inside the domain's expected ownership. Exposed-file and login-portal path checks need the separate *exposed files* option.
* **Third-party intelligence** (Shodan InternetDB, Shodan, Censys) is often stale. Its findings are *Unconfirmed* until a second, independent source agrees: Censys, the agent's own active check, SANS ISC attack reports (for flagged addresses), or an analyst. InternetDB and the Shodan API count as one source. Unconfirmed findings are listed but not alerted, counted or reported.
* **Threat intelligence** (look-alike domains, public code, leaked accounts, stolen logins) looks outside the organisation's own attack surface: other people's domains, public code and breaches. It is noisier and serves a threat-intelligence team rather than exposure management, so each check is off unless switched on (Settings → Threat intelligence). Switching one off closes its open findings; accepted risks are kept.
* **Resolution.** A finding resolves automatically only when a later scan actually re-checked the thing it is about and found it fixed; an outage or unreachable server never closes a finding.
* **Severity** is High, Medium, Low or Info; analysts can override it per finding with a reason.

## Rule summary

| ID | Rule | Finding type | Collection | Severity |
|---|---|---|---|---|
| EASM-BRAND-001 | A look-alike of your domain is registered | `lookalike-domain` | Passive: public sources (OSINT) | Medium when it accepts email (MX), otherwise Low |
| EASM-BRAND-002 | Accounts at your domain appear in a data breach | `leaked-credentials` | Passive: public sources (OSINT) | High for 5 or more accounts in one breach, otherwise Medium |
| EASM-BRAND-003 | Public code mentions your domain next to secret-like words | `repo-exposure` | Passive: public sources (OSINT) | Medium |
| EASM-BRAND-004 | Look-alike site copies yours | `phishing-clone` | Active: visits look-alike sites (separate switch) | High when the look-alike serves the same favicon (Shodan's MurmurHash3 hash) or a password field on a page with your title or name, Medium when only the page title matches |
| EASM-BRAND-005 | New certificate issued for a look-alike domain | `lookalike-tls-issued` | Passive: public sources (OSINT) | High (every reported look-alike accepts email or has a web address, see EASM-BRAND-001) |
| EASM-BRAND-006 | Internal package name could be published by anyone | `dependency-confusion` | Active: the organisation's own web services, then npm and PyPI (separate switch) | High when the name does not exist on npm or PyPI; Medium for a scoped npm name (@scope/name), which is only claimable if the scope is not registered |
| EASM-CLOUD-001 | Cloud storage bucket can be listed by anyone | `bucket-public` | Active: connects to the organisation's own servers | High; Medium for a bucket the site only links to whose name does not carry the domain's name (it may be a supplier's) |
| EASM-CLOUD-002 | Name points to a storage bucket that does not exist | `bucket-takeover` | Active: connects to the organisation's own servers | High |
| EASM-CLOUD-003 | Managed database or cache named in public DNS | `cloud-datastore` | Passive: DNS | Medium |
| EASM-CLOUD-006 | Cloud load balancer has no healthy backend | `orphaned-load-balancer` | Active: connects to the organisation's own servers | Medium |
| EASM-CLOUD-007 | Serverless function or API endpoint answers without authentication | `exposed-function-url` | Active: connects to the organisation's own servers | High when the JSON answer carries data (two or more fields or items), otherwise Medium |
| EASM-CLOUD-008 | Firebase database can be read by anyone | `firebase-public` | Active: connects to the organisation's own servers | High; Medium when the database is empty |
| EASM-DNS-001 | Dangling CNAME (possible subdomain takeover) | `dangling-cname` | Passive: DNS | High on a claim-able platform (see takeover platforms, plus the can-i-take-over-xyz services that report NXDOMAIN), otherwise Low |
| EASM-DNS-002 | Private address in public DNS | `private-ip` | Passive: DNS | Low |
| EASM-DNS-003 | Address outside expected ownership | `asn-unexpected` | Passive: DNS | High |
| EASM-DNS-004 | No CAA record | `email-auth/no-caa` | Passive: DNS | Low |
| EASM-DNS-005 | DNSSEC is not enabled | `email-auth/no-dnssec` | Passive: DNS | Low |
| EASM-DNS-006 | Domain registration expiring | `domain-expiry` | Passive: registration data (RDAP) | High within 14 days (or expired), Medium within 30, Low within 60 |
| EASM-DNS-007 | Name shows an unclaimed service page (subdomain takeover) | `subdomain-takeover` | Active: connects to the organisation's own servers | High |
| EASM-DNS-008 | Delegated zone can be taken over (dangling NS) | `dangling-ns` | Passive: DNS | High when the nameservers' domain is not registered, or when every delegated nameserver answers REFUSED or SERVFAIL, is not authoritative for the zone or does not exist; Medium when the nameservers' domain is registered but withdrawn from DNS |
| EASM-DNS-009 | Mail server record points at a lapsed or missing name (dangling MX) | `dangling-mx` | Passive: DNS | High when the mail server's domain is not registered, Medium when it is registered but withdrawn from DNS, Low when only the mail server name does not exist |
| EASM-DNS-010 | Nameserver allows a full zone transfer (AXFR) | `dns-zone-transfer` | Active: connects to the organisation's own servers | High |
| EASM-DNS-011 | DNS server resolves names for anyone | `dns-open-resolver` | Active: connects to the organisation's own servers | Medium |
| EASM-DNS-012 | Domain has no registrar transfer lock | `domain-unlocked` | Passive: registration data (RDAP) | Medium |
| EASM-DNS-013 | Wildcard DNS answers for any name | `dns-wildcard` | Passive: DNS | Low |
| EASM-DNS-014 | Your addresses are announced by a network that is not allowed to | `route-invalid` | Passive: routing data (RIPEstat) | High when a network announces addresses whose owner allows only other networks to; Medium when only the size of the block is wrong |
| EASM-EXP-001 | Sensitive service reachable from the internet | `exposed-service` | Third-party intelligence (needs a second source to be trusted) | High for the high-risk ports, Medium for the other risky ports (see risky ports) |
| EASM-EXP-002 | Host associated with known vulnerabilities (CVEs) | `known-vuln` | Third-party intelligence (needs a second source to be trusted) | High with any CVE in CISA KEV, an EPSS of 50% or more, a Metasploit exploit rated Great or Excellent, or 10 or more CVEs; otherwise Medium |
| EASM-EXP-003 | Address flagged as compromised or malicious | `ip-flagged` | Third-party intelligence (needs a second source to be trusted) | High when Shodan tags it, Medium when only SANS ISC or IPsum reports it |
| EASM-EXP-004 | End-of-life operating system or software | `eol-software` | Third-party intelligence (needs a second source to be trusted) | Medium |
| EASM-EXP-005 | Address is a Tor exit node | `tor-exit` | Passive: Tor Project exit list (download) | Medium |
| EASM-EXP-006 | Database, cache or control API answers without a password | `unauthenticated-datastore` | Active: connects to the organisation's own servers | High; Medium for Prometheus, which exposes configuration and metrics rather than data |
| EASM-EXP-008 | Site behind a CDN can be reached directly at its origin | `waf-origin-bypass` | Active: connects to the organisation's own servers | High |
| EASM-EXP-009 | Device accepts the default SNMP password | `snmp-default-creds` | Active: connects to the organisation's own servers | High |
| EASM-EXP-010 | NTLM sign-in reveals internal Windows details | `ntlm-info-leak` | Active: connects to the organisation's own servers | Low |
| EASM-EXP-011 | AI service is open to anyone | `exposed-ai-service` | Active: connects to the organisation's own servers | Per service (see AI services): High when anyone can use it, change it or run code; Medium when only its details were seen |
| EASM-MAIL-001 | No SPF record | `email-auth/no-spf` | Passive: DNS | Medium |
| EASM-MAIL-002 | More than one SPF record | `email-auth/spf-multiple` | Passive: DNS | High |
| EASM-MAIL-003 | SPF allows any sender | `email-auth/spf-permissive` | Passive: DNS | High |
| EASM-MAIL-004 | SPF is neutral (?all) | `email-auth/spf-neutral` | Passive: DNS | Medium |
| EASM-MAIL-005 | SPF uses the ptr mechanism | `email-auth/spf-ptr` | Passive: DNS | Low |
| EASM-MAIL-006 | SPF needs more than 10 DNS lookups | `email-auth/spf-too-many-lookups` | Passive: DNS | Medium |
| EASM-MAIL-007 | No DMARC record | `email-auth/no-dmarc` | Passive: DNS | Medium |
| EASM-MAIL-008 | DMARC policy is monitor-only | `email-auth/dmarc-p-none` | Passive: DNS | Low |
| EASM-MAIL-009 | DMARC leaves subdomains unprotected | `email-auth/dmarc-sp-none` | Passive: DNS | Medium |
| EASM-MAIL-010 | DMARC applies to only part of the mail | `email-auth/dmarc-pct` | Passive: DNS | Low |
| EASM-MAIL-011 | DMARC sends you no reports | `email-auth/dmarc-no-reports` | Passive: DNS | Low |
| EASM-MAIL-012 | No DKIM key found at common selector names | `email-auth/dkim-not-found` | Passive: DNS | Low |
| EASM-MAIL-013 | DKIM key is too short | `email-auth/dkim-weak-key` | Passive: DNS | Medium |
| EASM-MAIL-014 | DKIM key is 1024 bits | `email-auth/dkim-short-key` | Passive: DNS | Low |
| EASM-MAIL-015 | No MTA-STS policy | `email-auth/no-mta-sts` | Passive: DNS | Low |
| EASM-MAIL-016 | No TLS reporting address | `email-auth/no-tls-rpt` | Passive: DNS | Low |
| EASM-MAIL-017 | MTA-STS policy is published but unusable | `email-auth/mta-sts-broken` | Active: connects to the organisation's own servers | Medium |
| EASM-MAIL-018 | Mail or web address is on a spam blocklist | `email-auth/dnsbl-listed` | Passive: DNS | High when a mail address (an MX server or a single SPF ip4: entry) is listed, Medium when only the domain's or www's web address is |
| EASM-MAIL-019 | SPF trusts a domain anyone can register | `email-auth/spf-takeover` | Passive: DNS | High when the domain is not registered, Medium when it is registered but withdrawn from DNS |
| EASM-MAIL-020 | SPF includes a name with no SPF record | `email-auth/spf-broken-include` | Passive: DNS | Medium |
| EASM-MAIL-021 | DMARC record is not valid | `email-auth/dmarc-invalid` | Passive: DNS | Medium |
| EASM-MAIL-022 | DMARC reports go to a domain anyone can register | `email-auth/dmarc-report-takeover` | Passive: DNS | Medium |
| EASM-MAIL-023 | DMARC reports are not accepted by their destination | `email-auth/dmarc-reports-refused` | Passive: DNS | Low |
| EASM-MAIL-024 | DKIM key depends on a domain anyone can register | `email-auth/dkim-takeover` | Passive: DNS | High when the domain is not registered, Medium when it is registered but withdrawn from DNS |
| EASM-THREAT-001 | Your name or address is on a list of criminal infrastructure | `listed-malicious` | Passive: public sources (OSINT) | High; Medium when your own name is on the HaGeZi list, which collects many sources |
| EASM-THREAT-002 | A ransomware group claims to have attacked you | `ransomware-claim` | Passive: public sources (OSINT) | High when the post names the domain, Medium when only the name matches |
| EASM-THREAT-003 | Logins for your domain were stolen by malware | `infostealer-exposure` | Passive: public sources (OSINT) | High when staff logins are among them, Medium for customers' or users' logins only |
| EASM-TLS-001 | TLS certificate has expired | `tls-expired` | Active: connects to the organisation's own servers | High |
| EASM-TLS-002 | TLS certificate expires soon | `tls-expiring` | Active: connects to the organisation's own servers | High within 7 days, Medium within 30 |
| EASM-TLS-003 | TLS certificate does not match the host name | `tls-hostname` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-004 | TLS certificate is not trusted | `tls-untrusted` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-005 | Server still accepts TLS 1.0 / 1.1 | `tls-legacy` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-006 | TLS certificate uses a weak key | `tls-weak-key` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-007 | TLS certificate is signed with SHA-1 or MD5 | `tls-weak-signature` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-008 | HTTPS site does not send HSTS | `hsts-missing` | Active: connects to the organisation's own servers | Low |
| EASM-TLS-009 | HTTP does not redirect to HTTPS | `no-https-redirect` | Active: connects to the organisation's own servers | Low |
| EASM-TLS-010 | Server agrees to weak TLS cipher suites | `tls-weak-cipher` | Active: connects to the organisation's own servers | Medium |
| EASM-TLS-011 | Default certificate reveals internal host names | `tls-sni-hostname-leak` | Active: connects to the organisation's own servers | Low |
| EASM-TLS-012 | Certificate issued by an authority your CAA record does not allow | `ct-unauthorized-ca` | Passive: public sources (OSINT) | High |
| EASM-TLS-013 | New host appeared in Certificate Transparency and is live | `shadow-it-ct-subdomain` | Passive: public sources (OSINT) | Medium when the active web check reached a web service on it, otherwise Low |
| EASM-TLS-014 | Mail server encryption is missing, out of date or its certificate fails | `mail-server-tls` | Active: connects to the organisation's own servers | Medium without STARTTLS, or with a failing certificate when the domain publishes MTA-STS; otherwise Low (also for encryption older than TLS 1.2) |
| EASM-WEB-001 | Login portal or admin console is public | `login-portal` | Active: connects to the organisation's own servers | Per product (see login portals): High for infrastructure consoles, Medium for remote-access gateways, webmail/SSO and monitoring or collaboration tools, Low for website sign-ins |
| EASM-WEB-002 | Sensitive file or page is publicly readable | `exposed-path` | Active: connects to the organisation's own servers | Per file: High, Medium or Low (see sensitive files) |
| EASM-WEB-003 | Default web server page is public | `default-page` | Active: connects to the organisation's own servers | Low |
| EASM-WEB-004 | No security.txt on the main site | `no-security-txt` | Active: connects to the organisation's own servers | Low |
| EASM-WEB-005 | Web server directory listing is enabled | `directory-listing` | Active: connects to the organisation's own servers | High when the listing links to archives, dumps or backups (.zip, .tar, .sql, .bak, .dump, .db and similar), otherwise Medium |
| EASM-WEB-006 | API documentation or GraphQL schema is public | `exposed-api-schema` | Active: connects to the organisation's own servers | Medium for Swagger UI and GraphQL introspection, Low for an API description file; Low on hosts named like developer or test systems (dev, test, staging, qa, uat, sandbox, docs) |
| EASM-WEB-007 | CORS trusts any web site, with the visitor's cookies | `cors-credential-leak` | Active: connects to the organisation's own servers | High |
| EASM-WEB-008 | Application runs in debug mode or announces exact versions | `debug-mode-enabled` | Active: connects to the organisation's own servers | Per sign (see debug signs): High for interactive debuggers and environment dumps, Medium for detailed error pages; Low for headers announcing exact versions |
| EASM-WEB-009 | Page loads a script from a domain anyone can register | `second-order-script-takeover` | Active: connects to the organisation's own servers | High |
| EASM-WEB-010 | Session cookie without Secure or HttpOnly | `insecure-auth-cookie` | Active: connects to the organisation's own servers | Medium on a page recognised as a login portal (EASM-WEB-001), otherwise Low |
| EASM-WEB-011 | Baseline security headers are missing | `missing-security-headers` | Active: connects to the organisation's own servers | Medium when a login portal (EASM-WEB-001) can be framed (no X-Frame-Options or CSP frame-ancestors), otherwise Low |
| EASM-WEB-012 | API key or secret in a public web page | `secret-in-page` | Active: connects to the organisation's own servers | High for private keys and cloud, payment, code-hosting, messaging and AI service keys; Medium for a Slack webhook; Low for a Google API key |
| EASM-WEB-013 | Files that should not be public were archived from your site | `archived-exposure` | Passive: public sources (OSINT) | Medium for configuration or secrets files and database dumps or backups; Low for log files, admin or diagnostic pages, compressed archives and spreadsheets; Info for documents |
| EASM-WEB-014 | Web server runs software that is no longer supported | `outdated-software` | Active: connects to the organisation's own servers | Medium |
| EASM-WEB-015 | Web page uses a JavaScript library with a known hole | `vulnerable-js-library` | Active: connects to the organisation's own servers | Medium or Low, by the hole (see vulnerable JavaScript libraries) |
| EASM-WEB-016 | Page loads a script from a malicious domain | `malicious-script` | Active: connects to the organisation's own servers | High |

93 rules.

## DNS and domain

### EASM-DNS-001: Dangling CNAME (possible subdomain takeover)

* **Finding type:** `dangling-cname`
* **Collection:** Passive: DNS
* **Triggered when:** A CNAME record whose target does not exist (NXDOMAIN).
* **Severity:** High on a claim-able platform (see takeover platforms, plus the can-i-take-over-xyz services that report NXDOMAIN), otherwise Low
* **Evidence:** DNS resolvers (the name has a CNAME record whose target returns NXDOMAIN)
* **Why it matters:** The name is an alias (CNAME) for a target that no longer exists. It becomes exploitable only if someone else can claim that target: an unused name on a shared platform (GitHub Pages, Azure, S3, Heroku and similar), or a lapsed domain anyone can register. They could then serve content from your domain (phishing, malware, cookie theft). If the target cannot be claimed it is just a broken record: harmless to attackers but worth cleaning up. Severity is High only when the target is on a known claim-able platform.
* **What to do:** Delete the DNS record if the service is retired. If it is still needed, re-create the resource at the provider so you own the target again. Review other records that point at the same provider.

### EASM-DNS-002: Private address in public DNS

* **Finding type:** `private-ip`
* **Collection:** Passive: DNS
* **Triggered when:** An A/AAAA record in public DNS points at a private, loopback or other non-public address.
* **Severity:** Low
* **Evidence:** DNS resolvers (A/AAAA record in a non-public range)
* **Why it matters:** Internal addressing published in public DNS reveals network layout and can help attackers target internal systems (for example through DNS rebinding or SSRF).
* **What to do:** Remove the record from public DNS, or serve it only from an internal (split-horizon) zone.

### EASM-DNS-003: Address outside expected ownership

* **Finding type:** `asn-unexpected`
* **Collection:** Passive: DNS
* **Triggered when:** An address the domain's names resolve to is announced by a network (ASN) or organisation outside the expected ownership configured for the domain.
* **Severity:** High
* **Evidence:** DNS resolvers + ASN mapping (Team Cymru DNS WHOIS, RIPEstat fallback)
* **Why it matters:** The hostname resolves to a network that is not on this domain's list of expected ASNs or organisation keywords. That can be shadow IT, a forgotten vendor, a hijacked or poisoned DNS record, or an asset that was never meant to be public.
* **What to do:** Confirm who owns the address. If it is legitimate, add its ASN or organisation keyword to the domain so it stops alerting. If not, correct or remove the DNS record and investigate how it was created.

### EASM-DNS-004: No CAA record

* **Finding type:** `email-auth/no-caa`
* **Collection:** Passive: DNS
* **Triggered when:** No CAA record at the domain.
* **Severity:** Low
* **Evidence:** DNS resolvers (CAA records at the domain)
* **Why it matters:** Without CAA, any certificate authority may issue a certificate for your domain, which widens the chance of a mistaken or fraudulent certificate.
* **What to do:** Publish CAA records naming only the authorities you use, for example: 0 issue "letsencrypt.org".

### EASM-DNS-005: DNSSEC is not enabled

* **Finding type:** `email-auth/no-dnssec`
* **Collection:** Passive: DNS
* **Triggered when:** No DS record for the domain at its parent zone.
* **Severity:** Low
* **Evidence:** DNS resolvers (no DS record at the parent zone)
* **Why it matters:** Without DNSSEC, resolvers cannot detect forged DNS answers for your domain. It protects mainly against DNS spoofing and cache poisoning.
* **What to do:** Enable DNSSEC signing at your DNS provider and publish the DS record at your registrar. Skip this if your provider does not support it, and accept the risk.

### EASM-DNS-006: Domain registration expiring

* **Finding type:** `domain-expiry`
* **Collection:** Passive: registration data (RDAP)
* **Triggered when:** The registration expiry date in RDAP is close.
* **Severity:** High within 14 days (or expired), Medium within 30, Low within 60
* **Evidence:** RDAP (registry registration data)
* **Why it matters:** If the registration lapses, the domain and everything on it (website, email, certificates) goes offline, and an attacker could re-register it and receive your mail.
* **What to do:** Renew the domain now and enable auto-renew with a current payment method. Make sure renewal notices go to a monitored mailbox.

### EASM-DNS-007: Name shows an unclaimed service page (subdomain takeover)

* **Finding type:** `subdomain-takeover`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A name's CNAME points at a service listed as claimable by can-i-take-over-xyz, and its home page shows that service's 'nothing here' text.
* **Severity:** High
* **Evidence:** Active check: the home page matched a can-i-take-over-xyz fingerprint for the service the CNAME points at
* **Why it matters:** The name still points at a hosting or SaaS service, but nothing is set up there any more and the service says so. Anyone can create a resource with that name and publish their own content (phishing, malware, cookie theft) on your domain.
* **What to do:** Delete the DNS record if the service is retired, or claim the name again at the provider in your own account. Check other records that point at the same provider.

### EASM-DNS-008: Delegated zone can be taken over (dangling NS)

* **Finding type:** `dangling-ns`
* **Collection:** Passive: DNS
* **Triggered when:** A zone is delegated (NS records, read from the domain's own nameservers when resolvers return SERVFAIL) to nameservers whose domain has no DNS delegation (NXDOMAIN; RDAP tells unregistered from on hold), or none of which serves the zone when asked directly for its SOA.
* **Severity:** High when the nameservers' domain is not registered, or when every delegated nameserver answers REFUSED or SERVFAIL, is not authoritative for the zone or does not exist; Medium when the nameservers' domain is registered but withdrawn from DNS
* **Evidence:** DNS: the zone's delegation read from your own nameservers, a direct question to each delegated nameserver, and whether the nameservers' domain is registered (with RDAP where enabled)
* **Why it matters:** Part of your domain is handed to nameservers that either no longer serve it or sit on a domain anyone can register. Whoever registers that domain, or creates the zone at the DNS provider, controls every record under the name: web sites, mail and certificates.
* **What to do:** If the zone is still used, set it up again at the DNS provider (or renew the nameservers' domain). If it is not, remove the NS records for it from your zone. Then check that nothing was published there in the meantime.

### EASM-DNS-009: Mail server record points at a lapsed or missing name (dangling MX)

* **Finding type:** `dangling-mx`
* **Collection:** Passive: DNS
* **Triggered when:** An MX record points at a mail server whose domain has no DNS delegation (NXDOMAIN; RDAP tells unregistered from on hold), or at a name that does not exist.
* **Severity:** High when the mail server's domain is not registered, Medium when it is registered but withdrawn from DNS, Low when only the mail server name does not exist
* **Evidence:** DNS: the MX records, whether each mail server name exists, and whether its domain is registered (with RDAP where enabled)
* **Why it matters:** When the mail server's domain is not registered, anyone can register it and receive the mail sent to this name, including password resets. When the name merely does not exist, mail cannot be delivered and the record is a leftover from a service that was given up.
* **What to do:** Point the MX record at your current mail service, or remove it. If the name should not receive mail at all, publish a null MX (0 .).

### EASM-DNS-010: Nameserver allows a full zone transfer (AXFR)

* **Finding type:** `dns-zone-transfer`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: one of the domain's nameservers, on the domain's own networks, answers a zone transfer (AXFR over TCP) with records.
* **Severity:** High
* **Evidence:** Active check: a zone-transfer request to the domain's own nameservers
* **Why it matters:** Anyone can download every record in the zone: internal host names, test systems and services that are not linked anywhere. It is a ready-made target list.
* **What to do:** Allow zone transfers only to your secondary nameservers (by address or TSIG key) in the nameserver's configuration.

### EASM-DNS-011: DNS server resolves names for anyone

* **Finding type:** `dns-open-resolver`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: an address of the organisation whose port 53 is reported open answers a recursive question for example.com with an answer and the RA flag, without being authoritative.
* **Severity:** Medium
* **Evidence:** Active check: one recursive question for example.com to an address with port 53 open
* **Why it matters:** Open resolvers are abused to amplify denial-of-service attacks against others, which gets your addresses blocklisted, and they reveal what your network looks up.
* **What to do:** Allow recursion only from your own networks, or stop running a resolver on the public address.

### EASM-DNS-012: Domain has no registrar transfer lock

* **Finding type:** `domain-unlocked`
* **Collection:** Passive: registration data (RDAP)
* **Triggered when:** The RDAP status list of a generic top-level domain (not two-letter country codes, many of which do not use these statuses) has neither clientTransferProhibited nor serverTransferProhibited.
* **Severity:** Medium
* **Evidence:** Registration data (RDAP status)
* **Why it matters:** Without clientTransferProhibited (or a registry lock), a domain can be moved to another registrar by anyone who gets into the registrar account or talks support into it. Losing the domain loses its web sites and mail.
* **What to do:** Turn on the transfer lock in your registrar account (often called domain lock or transfer protection). For critical domains, ask the registrar about registry lock (serverTransferProhibited), which needs an out-of-band confirmation to change.

### EASM-DNS-013: Wildcard DNS answers for any name

* **Finding type:** `dns-wildcard`
* **Collection:** Passive: DNS
* **Triggered when:** Randomly generated names under the domain resolve to addresses (wildcard DNS).
* **Severity:** Low
* **Evidence:** DNS: randomly generated names under the domain were looked up
* **Why it matters:** Every name under the domain resolves, even ones that were never created. Forgotten names never stop resolving, so dangling records are hidden, mistyped or invented links reach your server, and asset counts are inflated.
* **What to do:** Remove the wildcard record unless a service needs it. If it is needed, make sure the server it points at answers unknown names with an error rather than content.

### EASM-DNS-014: Your addresses are announced by a network that is not allowed to

* **Finding type:** `route-invalid`
* **Collection:** Passive: routing data (RIPEstat)
* **Triggered when:** The block of addresses a name points into is announced by a network that the block's RPKI record (ROA) does not allow (invalid_asn), or in a smaller piece than it allows (invalid_length). A block without a record is not reported. Each block is asked once a day, at most 40 new ones per scan.
* **Severity:** High when a network announces addresses whose owner allows only other networks to; Medium when only the size of the block is wrong
* **Evidence:** Team Cymru (who announces the block) and RIPEstat (what its owner allows, RPKI)
* **Why it matters:** Either another network is hijacking the route, and can then read or answer traffic meant for you, or the block's owner changed provider and forgot to update the record. In both cases networks that check, which include most large ones, drop the route, so some visitors cannot reach you.
* **What to do:** Ask whoever provides the addresses (your hosting provider, or your own network team) whether the announcing network is right. If it is, have the block's owner correct its ROA at the regional registry. If it is not, treat it as a hijack: ask your provider to contact the announcing network and its upstreams.

## Email authentication

### EASM-MAIL-001: No SPF record

* **Finding type:** `email-auth/no-spf`
* **Collection:** Passive: DNS
* **Triggered when:** No TXT record starting v=spf1 at the domain apex.
* **Severity:** Medium
* **Evidence:** DNS resolvers (TXT at the domain apex)
* **Why it matters:** Without SPF, receivers cannot tell which servers may send mail for the domain, so spoofed mail is more likely to be delivered.
* **What to do:** Publish a TXT record such as "v=spf1 include:<your mail provider> -all" listing only the services that send your mail.

### EASM-MAIL-002: More than one SPF record

* **Finding type:** `email-auth/spf-multiple`
* **Collection:** Passive: DNS
* **Triggered when:** More than one SPF record at the apex.
* **Severity:** High
* **Evidence:** DNS resolvers (several TXT records starting v=spf1)
* **Why it matters:** The SPF standard allows exactly one record. With two, receivers report an error and SPF fails for all mail from the name, including your own legitimate mail.
* **What to do:** Merge the records into one (combine the include: parts) and delete the others.

### EASM-MAIL-003: SPF allows any sender

* **Finding type:** `email-auth/spf-permissive`
* **Collection:** Passive: DNS
* **Triggered when:** The SPF record, or one it includes, ends in +all or all.
* **Severity:** High
* **Evidence:** DNS resolvers (SPF TXT record ends in +all or all)
* **Why it matters:** The SPF record authorises every server on the internet to send as this domain, which defeats the control entirely.
* **What to do:** End the record with -all (or ~all while testing) after listing your legitimate senders.

### EASM-MAIL-004: SPF is neutral (?all)

* **Finding type:** `email-auth/spf-neutral`
* **Collection:** Passive: DNS
* **Triggered when:** The SPF record ends in ?all, or has neither an all term nor redirect=.
* **Severity:** Medium
* **Evidence:** DNS resolvers (SPF TXT record ends in ?all)
* **Why it matters:** A neutral policy tells receivers not to judge unlisted senders, so spoofed mail is not penalised.
* **What to do:** Change ?all to -all (reject) or ~all (soft fail) once your sender list is complete.

### EASM-MAIL-005: SPF uses the ptr mechanism

* **Finding type:** `email-auth/spf-ptr`
* **Collection:** Passive: DNS
* **Triggered when:** The SPF record uses the ptr mechanism.
* **Severity:** Low
* **Evidence:** DNS resolvers (SPF record contains ptr)
* **Why it matters:** The ptr mechanism is slow, puts load on other people's DNS and is discouraged by the SPF standard. Some receivers ignore it.
* **What to do:** Replace ptr with explicit ip4:, ip6: or include: entries for your senders.

### EASM-MAIL-006: SPF needs more than 10 DNS lookups

* **Finding type:** `email-auth/spf-too-many-lookups`
* **Collection:** Passive: DNS
* **Triggered when:** Evaluating SPF, including every include:, needs more than 10 DNS lookups.
* **Severity:** Medium
* **Evidence:** DNS resolvers (the SPF record and everything it includes, counted)
* **Why it matters:** SPF allows at most 10 DNS lookups. Over that, receivers give a permanent error and treat SPF as failed, so even your own mail may be rejected or marked as spam. The usual cause is stacking many include: services.
* **What to do:** Remove services you no longer use, replace includes with ip4:/ip6: ranges where the provider's addresses are stable, or use an SPF flattening service. Re-check after each change.

### EASM-MAIL-007: No DMARC record

* **Finding type:** `email-auth/no-dmarc`
* **Collection:** Passive: DNS
* **Triggered when:** No TXT record starting v=DMARC1 at _dmarc.<domain>.
* **Severity:** Medium
* **Evidence:** DNS resolvers (TXT at _dmarc.<domain>)
* **Why it matters:** Without DMARC there is no policy for mail that fails SPF/DKIM and no reporting, which makes phishing from your domain easier and harder to notice.
* **What to do:** Publish _dmarc TXT "v=DMARC1; p=none; rua=mailto:dmarc@<domain>", review the reports, then move to p=quarantine and p=reject.

### EASM-MAIL-008: DMARC policy is monitor-only

* **Finding type:** `email-auth/dmarc-p-none`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC policy is p=none.
* **Severity:** Low
* **Evidence:** DNS resolvers (DMARC record has p=none)
* **Why it matters:** Spoofed mail that fails authentication is still delivered; the record only collects reports.
* **What to do:** After confirming legitimate mail passes, raise the policy to p=quarantine and then p=reject.

### EASM-MAIL-009: DMARC leaves subdomains unprotected

* **Finding type:** `email-auth/dmarc-sp-none`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC record sets sp=none for subdomains.
* **Severity:** Medium
* **Evidence:** DNS resolvers (DMARC record has sp=none)
* **Why it matters:** The policy protects the main domain but sp=none switches it off for every subdomain, so attackers can send convincing mail from names like billing.yourdomain.
* **What to do:** Remove sp=none (subdomains then follow p=), or set sp=reject once legitimate subdomain senders are authorised.

### EASM-MAIL-010: DMARC applies to only part of the mail

* **Finding type:** `email-auth/dmarc-pct`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC record has pct below 100.
* **Severity:** Low
* **Evidence:** DNS resolvers (DMARC record has pct below 100)
* **Why it matters:** Only the stated percentage of failing mail is subject to the policy; the rest is delivered normally, so spoofing still gets through.
* **What to do:** Raise pct to 100 (or remove it) once the reports show legitimate mail passes.

### EASM-MAIL-011: DMARC sends you no reports

* **Finding type:** `email-auth/dmarc-no-reports`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC record has no rua= reporting address.
* **Severity:** Low
* **Evidence:** DNS resolvers (DMARC record has no rua=)
* **Why it matters:** Without reports you cannot see who is sending mail as your domain, or whether your own services fail authentication, so tightening the policy is guesswork.
* **What to do:** Add rua=mailto:<address> to the DMARC record, ideally to a DMARC reporting service that summarises the data.

### EASM-MAIL-012: No DKIM key found at common selector names

* **Finding type:** `email-auth/dkim-not-found`
* **Collection:** Passive: DNS
* **Triggered when:** No DKIM key at any of the common selector names (see DKIM selectors).
* **Severity:** Low
* **Evidence:** DNS resolvers (the common DKIM selector names, such as google, selector1, k1, s1)
* **Why it matters:** DKIM signs outgoing mail so receivers can trust it, and DMARC relies on it. DKIM selectors cannot be listed, so this check only tries common names: it may simply have missed a custom one.
* **What to do:** Confirm in your mail provider's settings that DKIM signing is on and which selector it uses. If it is on, accept the risk with a note; if not, turn it on and publish the key it gives you.

### EASM-MAIL-013: DKIM key is too short

* **Finding type:** `email-auth/dkim-weak-key`
* **Collection:** Passive: DNS
* **Triggered when:** A DKIM key is shorter than 1024 bits.
* **Severity:** Medium
* **Evidence:** DNS resolvers (the DKIM public key)
* **Why it matters:** Keys under 1024 bits can be broken with modest computing power, letting an attacker sign mail as your domain.
* **What to do:** Generate a 2048-bit key with your mail provider, publish it under a new selector, then retire the old one.

### EASM-MAIL-014: DKIM key is 1024 bits

* **Finding type:** `email-auth/dkim-short-key`
* **Collection:** Passive: DNS
* **Triggered when:** A DKIM key is exactly 1024 bits.
* **Severity:** Low
* **Evidence:** DNS resolvers (the DKIM public key)
* **Why it matters:** 1024-bit keys are still accepted but are no longer considered comfortable; 2048 bits is the recommended size.
* **What to do:** Rotate to a 2048-bit key at your next convenient maintenance window.

### EASM-MAIL-015: No MTA-STS policy

* **Finding type:** `email-auth/no-mta-sts`
* **Collection:** Passive: DNS
* **Triggered when:** No TXT record at _mta-sts.<domain>.
* **Severity:** Low
* **Evidence:** DNS resolvers (TXT at _mta-sts.<domain>)
* **Why it matters:** Mail between servers is encrypted only if both sides agree, and an attacker on the network path can strip that. MTA-STS tells senders to require TLS when delivering to you.
* **What to do:** Publish a policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt and a TXT record at _mta-sts.<domain>; start in testing mode, then switch to enforce.

### EASM-MAIL-016: No TLS reporting address

* **Finding type:** `email-auth/no-tls-rpt`
* **Collection:** Passive: DNS
* **Triggered when:** No TXT record at _smtp._tls.<domain>.
* **Severity:** Low
* **Evidence:** DNS resolvers (TXT at _smtp._tls.<domain>)
* **Why it matters:** Without TLS-RPT you get no reports when other mail servers fail to deliver to you securely, so downgrade attacks and certificate problems go unnoticed.
* **What to do:** Publish a TXT record at _smtp._tls.<domain> such as "v=TLSRPTv1; rua=mailto:tls-reports@<domain>".

### EASM-MAIL-017: MTA-STS policy is published but unusable

* **Finding type:** `email-auth/mta-sts-broken`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With active checks on and a v=STSv1 record published: mta-sts.<domain> does not exist, its HTTPS certificate is not valid, /.well-known/mta-sts.txt does not answer 200, or the file lacks version: STSv1, a valid mode, max_age, or (unless mode is none) an mx: line.
* **Severity:** Medium
* **Evidence:** Active check: the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt, fetched the way a sending mail server does (valid certificate required)
* **Why it matters:** The TXT record says a policy exists, but senders cannot get a valid one, so they treat the domain as having none. Mail to you loses the protection MTA-STS was meant to give, and you may believe it is on.
* **What to do:** Make https://mta-sts.<domain>/.well-known/mta-sts.txt answer 200 over HTTPS with a certificate valid for that name, containing version: STSv1, mode, mx: lines for your mail servers and max_age. Change the id= in the TXT record whenever the file changes.

### EASM-MAIL-018: Mail or web address is on a spam blocklist

* **Finding type:** `email-auth/dnsbl-listed`
* **Collection:** Passive: DNS
* **Triggered when:** With spam blocklists switched on: an IPv4 address of the domain's mail servers, SPF entries, domain or www is listed on a blocklist (see spam blocklists): the lookup returns 127.0.0.x.
* **Severity:** High when a mail address (an MX server or a single SPF ip4: entry) is listed, Medium when only the domain's or www's web address is
* **Evidence:** DNS blocklist lookups (SpamCop, PSBL) for the addresses of your mail servers, SPF entries, domain and www
* **Why it matters:** Mail from a listed address is rejected or filed as spam by many receivers. A listing usually means the address sent spam, often because the server or an account on it was compromised.
* **What to do:** Find out why it was listed (the list's lookup page explains), fix the cause, such as a compromised account, an open relay or a hacked web form, then request removal from each list.

### EASM-MAIL-019: SPF trusts a domain anyone can register

* **Finding type:** `email-auth/spf-takeover`
* **Collection:** Passive: DNS
* **Triggered when:** The SPF record, or one it includes, trusts a name (include:, redirect=, a: or mx:) on another domain that has no DNS delegation (NXDOMAIN; RDAP tells unregistered from on hold).
* **Severity:** High when the domain is not registered, Medium when it is registered but withdrawn from DNS
* **Evidence:** DNS resolvers (the SPF record and every record it includes), then DNS and RDAP for each outside domain
* **Why it matters:** SPF accepts mail from whatever servers the included domain lists. Whoever registers the lapsed domain can list their own, and then send mail as you that passes SPF, and with it DMARC.
* **What to do:** Remove the term that names the lapsed domain from the SPF record. It usually belongs to a mail service you no longer use.

### EASM-MAIL-020: SPF includes a name with no SPF record

* **Finding type:** `email-auth/spf-broken-include`
* **Collection:** Passive: DNS
* **Triggered when:** An include: or redirect= in the SPF record, or in one it includes, points at a name with no SPF record or with more than one.
* **Severity:** Medium
* **Evidence:** DNS resolvers (the SPF record and every record it includes)
* **Why it matters:** Receivers treat the whole SPF check as an error when they reach the broken term. Genuine mail can be refused or marked as spam, and SPF no longer tells it apart from forged mail.
* **What to do:** Correct the include: or redirect= name with your mail provider's documentation, or remove it if you no longer use that service.

### EASM-MAIL-021: DMARC record is not valid

* **Finding type:** `email-auth/dmarc-invalid`
* **Collection:** Passive: DNS
* **Triggered when:** More than one DMARC record, or a DMARC record whose p= is missing or not none, quarantine or reject.
* **Severity:** Medium
* **Evidence:** DNS resolvers (TXT at _dmarc.<domain>)
* **Why it matters:** Receivers ignore a DMARC record they cannot use, so the domain is as open to spoofing as if it had none, while looking protected.
* **What to do:** Publish exactly one TXT record at _dmarc.<domain>, starting v=DMARC1; and followed by p=none, p=quarantine or p=reject.

### EASM-MAIL-022: DMARC reports go to a domain anyone can register

* **Finding type:** `email-auth/dmarc-report-takeover`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC record sends reports (rua= or ruf=) to an address on a domain that is not registered.
* **Severity:** Medium
* **Evidence:** DNS resolvers (rua= and ruf= in the DMARC record), then DNS and RDAP for each outside domain
* **Why it matters:** The reports show which servers and services send mail as you, and failure reports can hold parts of messages. Whoever registers the domain receives them, and you lose sight of abuse of your domain.
* **What to do:** Change rua= and ruf= to an address you control or to your current DMARC reporting service.

### EASM-MAIL-023: DMARC reports are not accepted by their destination

* **Finding type:** `email-auth/dmarc-reports-refused`
* **Collection:** Passive: DNS
* **Triggered when:** The DMARC record sends reports to another organisation's domain, which has no v=DMARC1 record at <domain>._report._dmarc.<that domain> to accept them.
* **Severity:** Low
* **Evidence:** DNS resolvers (TXT at <domain>._report._dmarc.<report domain>)
* **Why it matters:** Mail receivers check that another organisation agreed to take your reports. Without that record most send nothing, so you do not see who sends mail as your domain.
* **What to do:** Ask the reporting service to authorise your domain, or publish v=DMARC1 at the name shown if you run the receiving domain. Or use an address on your own domain.

### EASM-MAIL-024: DKIM key depends on a domain anyone can register

* **Finding type:** `email-auth/dkim-takeover`
* **Collection:** Passive: DNS
* **Triggered when:** A DKIM key at a common selector name (see DKIM selectors) is a CNAME to a name on another domain that has no DNS delegation (NXDOMAIN; RDAP tells unregistered from on hold).
* **Severity:** High when the domain is not registered, Medium when it is registered but withdrawn from DNS
* **Evidence:** DNS resolvers (the CNAME at common DKIM selector names), then DNS and RDAP for the domain it points at
* **Why it matters:** Receivers trust mail signed with the key found through this alias. Whoever registers the lapsed domain chooses that key, so they can send mail as you that passes DKIM and DMARC.
* **What to do:** Delete the DKIM alias from your DNS. It usually belongs to a mail service you no longer use.

## TLS and HTTPS

### EASM-TLS-001: TLS certificate has expired

* **Finding type:** `tls-expired`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate presented on an HTTPS port has expired.
* **Severity:** High
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** Browsers show a full-page warning and many clients refuse to connect, so the service is effectively down for ordinary users, and people learn to click through warnings.
* **What to do:** Renew the certificate now and install it on every server that answers for this name. Set up automatic renewal (for example ACME) and an expiry reminder.

### EASM-TLS-002: TLS certificate expires soon

* **Finding type:** `tls-expiring`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate expires within 30 days.
* **Severity:** High within 7 days, Medium within 30
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** When the certificate expires, browsers will block the site. Expiry is the most common cause of avoidable outages.
* **What to do:** Renew and install the certificate before the date shown. Automate renewal so this stops being a manual task.

### EASM-TLS-003: TLS certificate does not match the host name

* **Finding type:** `tls-hostname`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate does not cover the host name it was served for.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** The certificate presented was issued for other names, so browsers warn visitors. It often means a server is serving the wrong site or a certificate was never installed for this name.
* **What to do:** Install a certificate that lists this exact name (or a matching wildcard), or point the DNS name at the right server.

### EASM-TLS-004: TLS certificate is not trusted

* **Finding type:** `tls-untrusted`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate is self-signed, from an untrusted authority, has an incomplete chain, or is not yet valid.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** Self-signed certificates and certificates from unknown authorities cause browser warnings and cannot protect users from impersonation.
* **What to do:** Replace it with a certificate from a public authority, and make sure the server sends the full chain including intermediates.

### EASM-TLS-005: Server still accepts TLS 1.0 / 1.1

* **Finding type:** `tls-legacy`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A handshake offering only TLS 1.0 or only TLS 1.1 succeeds.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake with the server offering old protocol versions
* **Why it matters:** TLS 1.0 and 1.1 are deprecated and have known weaknesses; compliance standards such as PCI DSS forbid them.
* **What to do:** Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3 on the server, load balancer or CDN setting.

### EASM-TLS-006: TLS certificate uses a weak key

* **Finding type:** `tls-weak-key`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate key is RSA under 2048 bits or ECDSA under 256 bits.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** RSA keys under 2048 bits (or small elliptic-curve keys) are below what browsers and standards require and are within reach of well-funded attackers.
* **What to do:** Issue a new certificate with a 2048-bit (or larger) RSA key or a P-256 ECDSA key, and revoke the old one.

### EASM-TLS-007: TLS certificate is signed with SHA-1 or MD5

* **Finding type:** `tls-weak-signature`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The certificate is signed with SHA-1, MD5 or MD2.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake with the server
* **Why it matters:** SHA-1 and MD5 signatures can be forged; browsers reject such certificates, so the site shows warnings or fails.
* **What to do:** Re-issue the certificate with a SHA-256 signature from a current certificate authority.

### EASM-TLS-008: HTTPS site does not send HSTS

* **Finding type:** `hsts-missing`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** An HTTPS site with a valid certificate answers 2xx without a Strict-Transport-Security header.
* **Severity:** Low
* **Evidence:** Active check: the response headers of the HTTPS site
* **Why it matters:** Without Strict-Transport-Security, a browser may still make its first request over plain HTTP, where an attacker on the network can intercept or redirect it (SSL stripping).
* **What to do:** Send Strict-Transport-Security: max-age=31536000; includeSubDomains once every name under the domain works over HTTPS.

### EASM-TLS-009: HTTP does not redirect to HTTPS

* **Finding type:** `no-https-redirect`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** Port 80 answers with content instead of redirecting to https://, while the same host serves HTTPS.
* **Severity:** Low
* **Evidence:** Active check: a request to port 80 compared with port 443
* **Why it matters:** Visitors who type the address or follow an old link stay on unencrypted HTTP, where anyone on the network can read or change what they see.
* **What to do:** Redirect all HTTP requests to HTTPS (a 301) and enable HSTS once HTTPS works everywhere.

### EASM-TLS-010: Server agrees to weak TLS cipher suites

* **Finding type:** `tls-weak-cipher`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: a TLS 1.2 ClientHello offering only weak suites (see weak cipher suites) is answered with a ServerHello choosing one of them. Up to four are named.
* **Severity:** Medium
* **Evidence:** Active check: a TLS handshake offering only weak suites (NULL, export, RC4, DES, 3DES, anonymous)
* **Why it matters:** These suites give no or breakable encryption, or no authentication of the server, so traffic can be read or tampered with. Compliance standards (PCI DSS and others) forbid them.
* **What to do:** Allow only AEAD suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy on the server, load balancer or CDN, and remove the legacy ones.

### EASM-TLS-011: Default certificate reveals internal host names

* **Finding type:** `tls-sni-hostname-leak`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** An address serving HTTPS on 443, asked without SNI, shows a certificate naming an internal-looking host (a single label, or a top-level domain that is not public, such as corp, local, lan or internal) or a name under the domain that the scan has not seen.
* **Severity:** Low
* **Evidence:** Active check: a TLS handshake with the address without a host name (no SNI)
* **Why it matters:** The certificate a server shows to anyone who connects by IP address names internal systems or hosts you have not published. That maps your addresses to internal and cloud host names for an attacker, and points at forgotten services.
* **What to do:** Configure the server or load balancer's default certificate to one that names nothing internal (or to refuse connections without SNI), and review the hosts named.

### EASM-TLS-012: Certificate issued by an authority your CAA record does not allow

* **Finding type:** `ct-unauthorized-ca`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** A certificate in Certificate Transparency, issued in the last 30 days and still valid, comes from an authority (recognised from its issuer name, see CAA authorities) that the CAA records governing one of its names do not allow (issuewild for wildcard names). Names with no CAA record up to the domain are not checked.
* **Severity:** High
* **Evidence:** Certificate Transparency logs compared with the CAA records that govern each name
* **Why it matters:** A publicly trusted certificate exists for your name from an authority you did not authorise. It may have been obtained by an attacker who controls part of your DNS or web traffic, by a team using an unapproved provider, or the CAA record may have changed after issuance.
* **What to do:** Find out who requested it (the crt.sh entry shows the details). If nobody in your organisation did, ask the authority to revoke it and look for how it was obtained. If it was legitimate, add that authority to the CAA record or move the service to an approved one, then accept the risk.

### EASM-TLS-013: New host appeared in Certificate Transparency and is live

* **Finding type:** `shadow-it-ct-subdomain`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** After the baseline scan, a host name first listed by Certificate Transparency (crt.sh or CertSpotter) resolves to an address that is not a wildcard answer.
* **Severity:** Medium when the active web check reached a web service on it, otherwise Low
* **Evidence:** Certificate Transparency logs (crt.sh, CertSpotter), DNS, and the active web check where enabled
* **Why it matters:** A certificate was issued for a name nobody had seen before, and the name is live. That is someone publishing a new service under your domain, which may not have been reviewed for security or may not be yours at all.
* **What to do:** Find the owner of the new service and confirm it is approved and maintained. If it is not wanted, remove its DNS records. Once reviewed, accept the risk on the finding.

### EASM-TLS-014: Mail server encryption is missing, out of date or its certificate fails

* **Finding type:** `mail-server-tls`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A mail server named in the domain's MX records, on the organisation's own addresses, does not offer STARTTLS on port 25, offers only encryption older than TLS 1.2, or presents a certificate that is expired, untrusted or for another name. No message is offered. Nothing is reported when port 25 cannot be reached.
* **Severity:** Medium without STARTTLS, or with a failing certificate when the domain publishes MTA-STS; otherwise Low (also for encryption older than TLS 1.2)
* **Evidence:** Active check: a STARTTLS handshake on port 25 of your own mail servers
* **Why it matters:** Without encryption, mail sent to you can be read or changed on the way. With a certificate that fails checks, senders cannot tell your server from an impostor, and those that enforce MTA-STS do not deliver.
* **What to do:** Turn on STARTTLS with TLS 1.2 or later, and install a certificate from a public authority that covers the name in the MX record. Renew it automatically.

## Web exposure

### EASM-WEB-001: Login portal or admin console is public

* **Finding type:** `login-portal`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page, or a product's well-known sign-in page, is recognised as one of the login portals listed below.
* **Severity:** Per product (see login portals): High for infrastructure consoles, Medium for remote-access gateways, webmail/SSO and monitoring or collaboration tools, Low for website sign-ins
* **Evidence:** Active check: the site's home page, and well-known sign-in pages, recognised by the product's own wording
* **Why it matters:** VPN and remote-access gateways (Fortinet, Ivanti, Citrix, Palo Alto, Cisco, SonicWall) are the devices attackers exploit first after a vulnerability is published, often within days. Webmail and single sign-on pages attract password spraying. Administration consoles (Tomcat Manager, Jenkins, phpMyAdmin, hypervisors, firewalls, Kubernetes tools) give full control when a password is guessed or a flaw is found.
* **What to do:** Administration consoles: make them reachable only from an internal network or VPN. Gateways and sign-in pages that must be public: patch within days of vendor advisories, require MFA, rate-limit and monitor failed sign-ins. Accept the risk with a note for portals that are meant to be public.

### EASM-WEB-002: Sensitive file or page is publicly readable

* **Finding type:** `exposed-path`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A well-known sensitive file or page answers 200 and its content passes the file's own test (and is not the site's catch-all page).
* **Severity:** Per file: High, Medium or Low (see sensitive files)
* **Evidence:** Active check: a request for a well-known path, confirmed by its content
* **Why it matters:** Files such as .git folders, .env files, backups and status pages leak source code, passwords, API keys and internal details that let attackers go much further.
* **What to do:** Block public access to the path in the web server configuration and remove the file from the web root. Treat any secrets in it as compromised and rotate them.

### EASM-WEB-003: Default web server page is public

* **Finding type:** `default-page`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page answers 200 with a web server's default page (see default pages).
* **Severity:** Low
* **Evidence:** Active check: the page served at the root of the site
* **Why it matters:** A default page shows that software was installed and never configured or maintained. Such servers are often unpatched and missing from inventories.
* **What to do:** Find out who owns the server. Either put the intended site there and harden it, or take the server offline and remove the DNS record.

### EASM-WEB-004: No security.txt on the main site

* **Finding type:** `no-security-txt`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The domain or www over HTTPS has no /.well-known/security.txt with a Contact: line.
* **Severity:** Low
* **Evidence:** Active check: a request for /.well-known/security.txt on the domain and www (HTTPS)
* **Why it matters:** Researchers who find a vulnerability have no published way to report it (RFC 9116), so reports get lost or end up public instead.
* **What to do:** Publish /.well-known/security.txt with at least a Contact: line (an email or form) and an Expires: date.

### EASM-WEB-005: Web server directory listing is enabled

* **Finding type:** `directory-listing`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page is a web server's directory listing ("Index of /").
* **Severity:** High when the listing links to archives, dumps or backups (.zip, .tar, .sql, .bak, .dump, .db and similar), otherwise Medium
* **Evidence:** Active check: the home page is an automatic folder index ("Index of /")
* **Why it matters:** Anyone can browse and download every file in the folder, including ones never linked from the site. Archives, database dumps and backups found this way often hold source code, data and passwords.
* **What to do:** Turn off directory indexes on the web server (Apache: Options -Indexes; nginx: autoindex off; IIS: Directory Browsing off), remove files that should not be public, and put an index page in the folder.

### EASM-WEB-006: API documentation or GraphQL schema is public

* **Finding type:** `exposed-api-schema`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With sensitive-path checks on: an OpenAPI/Swagger description or Swagger UI answers 200 (see API schema paths), or a read-only GraphQL introspection query to /graphql or /api/graphql returns the schema's types.
* **Severity:** Medium for Swagger UI and GraphQL introspection, Low for an API description file; Low on hosts named like developer or test systems (dev, test, staging, qa, uat, sandbox, docs)
* **Evidence:** Active check: well-known API description and Swagger UI paths, and a read-only GraphQL introspection query
* **Why it matters:** A full map of the API, every endpoint, parameter, query and mutation, tells an attacker exactly what to try, including internal or admin operations that were never meant to be found. Swagger UI also lets anyone call the API from a browser.
* **What to do:** If the API is not deliberately public, put its documentation behind sign-in or remove it from production, and turn off GraphQL introspection in production. If it is public on purpose, accept the risk.

### EASM-WEB-007: CORS trusts any web site, with the visitor's cookies

* **Finding type:** `cors-credential-leak`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A request to / with Origin: https://easm-cors-check-<random>.example is answered with that exact origin in Access-Control-Allow-Origin and Access-Control-Allow-Credentials: true.
* **Severity:** High
* **Evidence:** Active check: a request with a made-up Origin header, looking at the Access-Control-Allow-* response headers
* **Why it matters:** The server tells browsers that any site may read its responses on behalf of the visitor, cookies included. A malicious page a signed-in user visits can then read their data from this service.
* **What to do:** Compare the Origin header against an allow-list of your own sites instead of echoing it back, and only send Access-Control-Allow-Credentials: true for those origins.

### EASM-WEB-008: Application runs in debug mode or announces exact versions

* **Finding type:** `debug-mode-enabled`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version or X-Generator carries a version number; or, with sensitive-path checks on, a made-up path or a debug endpoint shows a debugger or debug error page.
* **Severity:** Per sign (see debug signs): High for interactive debuggers and environment dumps, Medium for detailed error pages; Low for headers announcing exact versions
* **Evidence:** Active check: response headers, the error page for a made-up path, and well-known debug endpoints (Laravel Ignition, Symfony profiler)
* **Why it matters:** Interactive debuggers (Werkzeug, Laravel Ignition with commands enabled) let anyone run code on the server. Debug error pages and profilers show configuration, paths, and sometimes passwords. Exact version headers tell an attacker which known vulnerabilities to try.
* **What to do:** Switch debug mode off in production (DEBUG = False, APP_DEBUG=false, the framework's production environment), remove profilers and debug endpoints, and stop sending X-Powered-By and version headers.

### EASM-WEB-009: Page loads a script from a domain anyone can register

* **Finding type:** `second-order-script-takeover`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page loads a <script src> from a domain outside the site's own whose registrable domain has no DNS delegation (NXDOMAIN; RDAP tells unregistered from on hold).
* **Severity:** High
* **Evidence:** Active check: the <script src> addresses on the home page, then DNS (and RDAP where enabled) for each outside domain
* **Why it matters:** The site runs JavaScript from a domain that has lapsed. Whoever registers it serves their own script to every visitor: stealing sessions and passwords, or changing what the page shows.
* **What to do:** Remove the script tag, or host the script yourself. Re-register the domain if it was yours, and review the site's other third-party scripts (Subresource Integrity helps for fixed files).

### EASM-WEB-010: Session cookie without Secure or HttpOnly

* **Finding type:** `insecure-auth-cookie`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page sets a cookie whose name looks like a session or sign-in cookie (sess, sid, auth, token, jwt, login, remember, PHPSESSID, JSESSIONID and similar) without HttpOnly, or over HTTPS without Secure.
* **Severity:** Medium on a page recognised as a login portal (EASM-WEB-001), otherwise Low
* **Evidence:** Active check: the Set-Cookie headers on the home page
* **Why it matters:** Without HttpOnly, any script injected into the page can read the session cookie and take over the account. Without Secure, the cookie is also sent over plain HTTP, where anyone on the network can read it.
* **What to do:** Set HttpOnly and Secure (and SameSite=Lax or Strict) on session and sign-in cookies, usually a single setting in the framework or web server.

### EASM-WEB-011: Baseline security headers are missing

* **Finding type:** `missing-security-headers`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** A 2xx HTML home page lacks Content-Security-Policy, X-Frame-Options (or CSP frame-ancestors), or X-Content-Type-Options: nosniff.
* **Severity:** Medium when a login portal (EASM-WEB-001) can be framed (no X-Frame-Options or CSP frame-ancestors), otherwise Low
* **Evidence:** Active check: the response headers of the home page
* **Why it matters:** Without Content-Security-Policy, an injected script runs unhindered. Without X-Frame-Options (or CSP frame-ancestors), other sites can frame the page to trick users into clicking (clickjacking), which matters most on sign-in pages. Without X-Content-Type-Options: nosniff, browsers may run files as a different type than intended.
* **What to do:** Send Content-Security-Policy (start in report-only mode), X-Frame-Options: DENY or CSP frame-ancestors 'none', and X-Content-Type-Options: nosniff, from the web server or framework.

### EASM-WEB-012: API key or secret in a public web page

* **Finding type:** `secret-in-page`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With sensitive-path checks on: the home page or one of the first five of the site's own scripts contains a token in a format that is secret by itself (see secret formats). Only the token's type, a masked form and a hash are stored.
* **Severity:** High for private keys and cloud, payment, code-hosting, messaging and AI service keys; Medium for a Slack webhook; Low for a Google API key
* **Evidence:** Active check: the home page and the first five of the site's own scripts, matched against secret key formats (the value is not stored)
* **Why it matters:** Everything a web page or script contains is public. A live key in it lets anyone use the service it belongs to as you: read data, run up charges, send email or messages in your name, or reach your code and cloud. Automated scanners collect such keys within hours.
* **What to do:** Revoke the key at the service now and issue a new one (removing it from the page is not enough: it has been public). Keep keys on the server side, behind your own API, and check the service's logs for use you do not recognise.

### EASM-WEB-013: Files that should not be public were archived from your site

* **Finding type:** `archived-exposure`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** With archived-file discovery on: the Wayback Machine holds a capture (HTTP 200) of a URL on the domain or a subdomain whose path is a configuration or secrets file (.env, .git/config, .htpasswd, private keys, wp-config.php backups...), a database dump or backup (.sql, .bak, .dump...), a log file, an admin or diagnostic page (phpMyAdmin, server-status, Spring actuator...), a compressed archive, a spreadsheet or data export, or a document. One finding per host and kind, quoting the newest five URLs.
* **Severity:** Medium for configuration or secrets files and database dumps or backups; Low for log files, admin or diagnostic pages, compressed archives and spreadsheets; Info for documents
* **Evidence:** Wayback Machine (web.archive.org)
* **Why it matters:** The public web archive kept copies of files from your hosts that often hold secrets or personal data: configuration and .env files, database dumps, backups, logs, admin pages, spreadsheets or documents. Anyone can download the archived copy, even after the file was removed from your site, and attackers search the archive for exactly these.
* **What to do:** Open each archived copy and see what it held. If it contains passwords, keys or tokens, change them. If it is still on your site, remove it or protect it. To have copies taken out of the archive, ask the Internet Archive (info@archive.org) as the site owner. Accept the risk for files that are meant to be public, such as published reports.

### EASM-WEB-014: Web server runs software that is no longer supported

* **Finding type:** `outdated-software`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The Server or X-Powered-By header names a version of PHP, Microsoft IIS, Apache or OpenSSL whose vendor support has ended (see unsupported server software). PHP and OpenSSL are skipped when the headers show a Linux distribution's build, because the distribution may still be fixing them.
* **Severity:** Medium
* **Evidence:** Active check: the Server and X-Powered-By response headers
* **Why it matters:** The vendor no longer fixes security holes in this version, so every one found since stays open, and the server tells attackers which version to look up.
* **What to do:** Upgrade to a supported version. If a hosting provider or extended-support contract still patches it, accept the risk with that reason. Hiding the header does not fix the software.

### EASM-WEB-015: Web page uses a JavaScript library with a known hole

* **Finding type:** `vulnerable-js-library`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page loads a library in a version with a published security hole, by the built-in list or by the rules of the Retire.js project. The version comes from the script's address, or from the banner in up to five of the site's own scripts (read when the storage or sensitive-path checks are on). Scripts on other hosts are judged by address only.
* **Severity:** Medium or Low, by the hole (see vulnerable JavaScript libraries)
* **Evidence:** Active check: script addresses on the home page and the banners in the site's own scripts, compared with a built-in list and Retire.js
* **Why it matters:** Attackers look for pages with these versions. Where the page passes visitor input to the affected function, they can run their own script in a visitor's browser, steal the session or change what the page shows.
* **What to do:** Update the library, or the theme or plugin that brings it, to the version named or later, and test the page. If your supplier has patched the old version, accept the risk with that reason.

### EASM-WEB-016: Page loads a script from a malicious domain

* **Finding type:** `malicious-script`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** The home page loads a <script src> from a host used in the 2024 polyfill.io attack (polyfill.io, bootcdn.net, bootcss.com, staticfile.net, staticfile.org and the operator's other domains), or from a domain on the HaGeZi threat list. The list is not used once it is older than three days.
* **Severity:** High
* **Evidence:** Active check: script addresses on the home page, compared with the domains of known script attacks and with HaGeZi Threat Intelligence Feeds
* **Why it matters:** A script runs with full rights on your page. Whoever controls that domain can read what visitors type, take over their sessions, send them to other sites or show them false content. In the polyfill.io attack, more than 100,000 sites did this to their visitors without knowing.
* **What to do:** Remove the script now. If you still need what it did, host the file yourself or take it from the library's own source, and add an integrity attribute (Subresource Integrity) to scripts from other hosts. Then check what the script did while it was there, and limit script hosts with a Content-Security-Policy.

## Cloud and storage

### EASM-CLOUD-001: Cloud storage bucket can be listed by anyone

* **Finding type:** `bucket-public`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With storage checks on: a bucket or container that a name points at, or that the home page or the site's own scripts link to, lists its contents to anyone. Checked on Amazon S3, Google Cloud Storage, DigitalOcean Spaces, Alibaba Cloud OSS, Azure Blob Storage (containers) and Firebase Storage.
* **Severity:** High; Medium for a bucket the site only links to whose name does not carry the domain's name (it may be a supplier's)
* **Evidence:** Active check: an unauthenticated request to the storage provider
* **Why it matters:** Anyone can list and probably download the files in the bucket. Data leaks from public buckets are among the most common cloud breaches.
* **What to do:** Turn on the provider's block-public-access setting, review the bucket policy and ACLs, and check what was exposed.

### EASM-CLOUD-002: Name points to a storage bucket that does not exist

* **Finding type:** `bucket-takeover`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With storage checks on: a name points at, or the site loads files from, an Amazon S3, Google Cloud Storage, DigitalOcean Spaces or Alibaba Cloud OSS bucket that does not exist (NoSuchBucket). Bucket names on these are first come, first served.
* **Severity:** High
* **Evidence:** Active check: an unauthenticated request to the storage provider
* **Why it matters:** The DNS name still points at a bucket that was deleted. Anyone can create a bucket with that name and serve their own content from your domain.
* **What to do:** Delete the DNS record, or re-create the bucket in your own account so that no one else can claim it.

### EASM-CLOUD-003: Managed database or cache named in public DNS

* **Finding type:** `cloud-datastore`
* **Collection:** Passive: DNS
* **Triggered when:** A name in public DNS is an alias for a managed database, cache or search service (see managed datastores).
* **Severity:** Medium
* **Evidence:** DNS resolvers (a CNAME points at a managed database, cache or search service)
* **Why it matters:** A name in public DNS is an alias for a managed database, cache or search cluster (RDS, Azure SQL, MongoDB Atlas, Redis, Elasticsearch and similar). The record does not prove the service is reachable, but it tells attackers exactly where it is, and these services are frequently exposed to the internet by mistake.
* **What to do:** Confirm the service accepts connections only from your private network (security group, firewall rule or private endpoint) and requires authentication. Prefer internal DNS names for databases; remove the public record if it is not needed.

### EASM-CLOUD-006: Cloud load balancer has no healthy backend

* **Finding type:** `orphaned-load-balancer`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: a name that is, or is an alias for, a cloud load balancer or traffic manager (see cloud endpoints) answers HTTP 502, 503 or 504.
* **Severity:** Medium
* **Evidence:** Active check: the web service behind a name pointing at a cloud load balancer or traffic manager
* **Why it matters:** A load balancer answering 502/503 serves nothing, which usually means the service behind it was removed but the name and balancer were left. Forgotten resources cost money, and on some platforms the name can be claimed by someone else.
* **What to do:** Restore the backend if the service is still needed; otherwise delete the load balancer and the DNS record that points at it.

### EASM-CLOUD-007: Serverless function or API endpoint answers without authentication

* **Finding type:** `exposed-function-url`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: a name that is, or is an alias for, a serverless function URL or API endpoint (see cloud endpoints) answers 200 with JSON that is not an error, without any credentials.
* **Severity:** High when the JSON answer carries data (two or more fields or items), otherwise Medium
* **Evidence:** Active check: the home page of a name that is a Lambda function URL, API Gateway, Cloud Run or Cloud Functions endpoint
* **Why it matters:** The function returns data to anyone on the internet without credentials. Function URLs are often created for testing with authentication set to none and then forgotten.
* **What to do:** Require authentication on the endpoint (IAM auth, an authoriser, or Cloud Run's require-authentication setting), or remove it if it is not used.

### EASM-CLOUD-008: Firebase database can be read by anyone

* **Finding type:** `firebase-public`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With storage checks on: a Firebase Realtime Database that the home page or the site's own scripts name answers a read of its top-level keys (/.json?shallow=true) without signing in.
* **Severity:** High; Medium when the database is empty
* **Evidence:** Active check: an unauthenticated, read-only request for the top-level keys of a Firebase Realtime Database the site names
* **Why it matters:** The database's security rules let anyone on the internet read it, and often write to it. App databases like this hold user records, messages and tokens; open ones are found and copied by automated scanners.
* **What to do:** Change the database's security rules so reads and writes need a signed-in user (".read": "auth != null" at the least, better per-user rules), then check what was exposed and whether anything was changed.

## Exposure intelligence

### EASM-EXP-001: Sensitive service reachable from the internet

* **Finding type:** `exposed-service`
* **Collection:** Third-party intelligence (needs a second source to be trusted)
* **Triggered when:** An intelligence source reports one of the risky ports open on an address of the domain. Addresses on a CDN edge are skipped: tagged cdn by Shodan, or inside the published Cloudflare, Fastly, CloudFront or GitHub Pages ranges.
* **Severity:** High for the high-risk ports, Medium for the other risky ports (see risky ports)
* **Evidence:** Exposure intelligence (Shodan InternetDB / Shodan / Censys scan data)
* **Why it matters:** Remote-administration, file-sharing and database ports are frequent targets for brute force, ransomware and exploitation of unpatched flaws. Scan data may be days old, so confirm the port is still open.
* **What to do:** Close the port on the firewall or security group, or restrict it to a VPN or allow-listed addresses. Where remote access is required, use a VPN or zero-trust gateway with MFA.

### EASM-EXP-002: Host associated with known vulnerabilities (CVEs)

* **Finding type:** `known-vuln`
* **Collection:** Third-party intelligence (needs a second source to be trusted)
* **Triggered when:** Shodan lists CVEs for the software versions seen on an address. CVEs in CISA KEV come first, then those with a Metasploit exploit that works over the network, then the highest FIRST EPSS scores. The finding also says how many of them public Nuclei templates test for. Shodan data alone leaves the finding unconfirmed (not counted or alerted): with active checks on, it is trusted when the agent's own web check sees the server announce the same product at the same version (Server or X-Powered-By header), or when an analyst confirms it.
* **Severity:** High with any CVE in CISA KEV, an EPSS of 50% or more, a Metasploit exploit rated Great or Excellent, or 10 or more CVEs; otherwise Medium
* **Evidence:** Exposure intelligence (CVE list from Shodan InternetDB / Shodan), ranked by CISA KEV, public exploits (Metasploit) and FIRST EPSS
* **Why it matters:** The service banners on this address match software versions with published vulnerabilities. Matches are inferred from banners, so some may not apply (for example if fixes were back-ported), but each is worth verifying.
* **What to do:** Check each CVE against the software actually running, apply vendor patches or upgrade, and re-scan. If the service does not need to be public, remove it from the internet.

### EASM-EXP-003: Address flagged as compromised or malicious

* **Finding type:** `ip-flagged`
* **Collection:** Third-party intelligence (needs a second source to be trusted)
* **Triggered when:** Shodan tags an address compromised, malware or doublepulsar, or SANS ISC shows it recently attacking: reports in the last 30 days from at least 100 DShield sensors, or a compromised-host feed listing (Emerging Threats compromised, CINS Army) seen in the last 30 days. Older or sparser ISC data is kept as evidence only. Or IPsum lists it on three or more public blacklists. The sources are independent, so any two together make the finding trusted.
* **Severity:** High when Shodan tags it, Medium when only SANS ISC or IPsum reports it
* **Evidence:** Exposure intelligence (tags on Shodan InternetDB / Shodan) and SANS Internet Storm Center: attack reports from many sensors, or a compromised-host feed listing, in the last 30 days; and IPsum, which lists addresses on three or more public blacklists
* **Why it matters:** Shodan tags this IP as compromised, running malware or carrying a known backdoor, or SANS ISC has recently seen it attacking other systems, or several public blacklists name it. It may be hosting attacker tooling or be part of a botnet. SANS ISC and blacklists show unwanted traffic, not how it started, so on their own they are rated Medium.
* **What to do:** Check what this address sends out and whether it is still yours (cloud addresses change hands). Treat the host as potentially compromised: isolate it, investigate, and rebuild from a known-good image if confirmed.

### EASM-EXP-004: End-of-life operating system or software

* **Finding type:** `eol-software`
* **Collection:** Third-party intelligence (needs a second source to be trusted)
* **Triggered when:** Shodan tags an address eol-os or eol-product.
* **Severity:** Medium
* **Evidence:** Exposure intelligence (eol tags on Shodan InternetDB / Shodan)
* **Why it matters:** Software that no longer receives security updates accumulates unpatched vulnerabilities that attackers can rely on. The evidence column lists the OS, software versions and services detected on the host so you can see what is out of support.
* **What to do:** Upgrade or replace the affected component, or isolate it behind a firewall until it can be retired.

### EASM-EXP-005: Address is a Tor exit node

* **Finding type:** `tor-exit`
* **Collection:** Passive: Tor Project exit list (download)
* **Triggered when:** An address the domain's names resolve to is on the Tor Project's current exit-node list.
* **Severity:** Medium
* **Evidence:** Tor Project bulk exit list (check.torproject.org)
* **Why it matters:** Traffic from anyone using Tor leaves the internet from this address. Abuse reports, blocklists and investigators will point at it, and on a server you did not mean to run as an exit it can mean the host was taken over.
* **What to do:** If the exit is intended, document it and keep it on a separate address from your services. If not, find and stop the Tor process and investigate how it got there.

### EASM-EXP-006: Database, cache or control API answers without a password

* **Finding type:** `unauthenticated-datastore`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on, for a port exposure data reports open on the organisation's own address: one read-only request (see datastore checks) is answered without credentials.
* **Severity:** High; Medium for Prometheus, which exposes configuration and metrics rather than data
* **Evidence:** Active check: one read-only request to a port exposure data reports open (Redis INFO, Memcached stats, Elasticsearch /, MongoDB listDatabases, Docker /version, kubelet /pods, anonymous FTP sign-in)
* **Why it matters:** Anyone on the internet can read, change or delete the data, and a Docker API or kubelet gives full control of the machine. Exposed databases like these are found by automated scanners within hours and are a common cause of breaches and ransom notes.
* **What to do:** Take the service off the internet (firewall or bind it to a private address), and turn on authentication. Then check its data and logs for signs that someone else already got in.

### EASM-EXP-008: Site behind a CDN can be reached directly at its origin

* **Finding type:** `waf-origin-bypass`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks and cloud ranges on: a name whose addresses are all in a CDN's published ranges serves a 2xx home page through the CDN, and one of the organisation's own web addresses, asked for the same name over HTTPS, returns the same status and the same page (identical, or the same title and a length within 20%).
* **Severity:** High
* **Evidence:** Active check: the site's home page through the CDN, compared with the same request sent straight to the organisation's own addresses
* **Why it matters:** An attacker who finds the origin address skips the CDN's web application firewall, rate limits and DDoS protection, and attacks the server directly.
* **What to do:** Let the origin accept traffic only from the CDN (its published address ranges, an authenticated origin pull, or a secret header), and change the origin address if it has been exposed for a long time.

### EASM-EXP-009: Device accepts the default SNMP password

* **Finding type:** `snmp-default-creds`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With the separate SNMP switch on, on addresses outside shared CDN networks: an SNMPv2c GET of sysDescr.0 to UDP 161 with the community public or private is answered.
* **Severity:** High
* **Evidence:** Active check (separate switch): one SNMP read of the device description with the community public, then private
* **Why it matters:** SNMP with a default community lets anyone read the device's configuration, interfaces and routing, and with private often change them. Network devices exposed like this are a favourite first step for attackers.
* **What to do:** Turn SNMP off on internet-facing interfaces, or use SNMPv3 with authentication and encryption, and change the communities on every device.

### EASM-EXP-010: NTLM sign-in reveals internal Windows details

* **Finding type:** `ntlm-info-leak`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: a web service answers an NTLM NEGOTIATE (on / and, for Microsoft-looking hosts, the usual Exchange, AD FS and certificate-services paths) with a challenge that names the Active Directory domain, computer or Windows build.
* **Severity:** Low
* **Evidence:** Active check: an NTLM sign-in offer (NEGOTIATE) to the web service, reading the server's challenge
* **Why it matters:** The challenge names the internal Active Directory domain, the server's computer name and its Windows build. That helps an attacker aim password spraying and pick exploits, and confirms an internal Windows server is reachable.
* **What to do:** Prefer modern sign-in (Kerberos behind a gateway, or SAML/OIDC) on internet-facing services, and keep Windows servers patched. Where NTLM must stay, accept the risk with a note.

### EASM-EXP-011: AI service is open to anyone

* **Finding type:** `exposed-ai-service`
* **Collection:** Active: connects to the organisation's own servers
* **Triggered when:** With network-service checks on: a web service answers one read-only request that is typical of an AI model server, notebook, cluster dashboard or vector database, without asking for a sign-in. Besides 80 and 443, only ports that exposure data already reports open are asked.
* **Severity:** Per service (see AI services): High when anyone can use it, change it or run code; Medium when only its details were seen
* **Evidence:** Active check: one read-only request typical of the product; nothing is sent to a model
* **Why it matters:** Model servers, notebooks and vector databases are often installed without a sign-in. Attackers look for them to use the models at your cost, to read the documents and prompts behind them, or, with notebooks and cluster dashboards, to run code on the server.
* **What to do:** Take it off the internet: listen on 127.0.0.1 or a private network, and reach it through a VPN or a proxy that asks for a sign-in. Switch on the product's own authentication where it has one, update it, and check its logs for use you do not recognise.

## Threat lists and ransomware

### EASM-THREAT-001: Your name or address is on a list of criminal infrastructure

* **Finding type:** `listed-malicious`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** A public address one of the domain's names points at is a botnet control server on Feodo Tracker, lies in a network on the Spamhaus DROP lists, or is announced by a network operator on Spamhaus ASN-DROP; or the domain, one of its names or the target of an alias is on the HaGeZi threat list of malware, phishing and scam domains; or (off by default) C2IntelFeeds lists the address as a Cobalt Strike server, or OpenPhish lists a phishing page on the domain or a name under it. Lists older than three days are not used. Closed when a current list no longer names the address, or no name points at it; a phishing listing stays until the name is gone or someone closes it, because that feed holds only the newest pages.
* **Severity:** High; Medium when your own name is on the HaGeZi list, which collects many sources
* **Evidence:** Threat lists downloaded and matched on this machine: Feodo Tracker and C2IntelFeeds (control servers), Spamhaus DROP and ASN-DROP (criminal networks), HaGeZi Threat Intelligence Feeds (malware, phishing and scam domains) and OpenPhish (phishing pages)
* **Why it matters:** These lists hold confirmed abuse. Either a server of yours was broken into and is used to control malware or host phishing, or one of your names points at an address that criminals now use. Visitors may be attacked under your name, and other organisations block listed addresses.
* **What to do:** Find out who runs the address. If it is your server, treat it as compromised: isolate it, keep its disk and logs, and rebuild it. If it is not, remove the DNS record that points there. For a phishing page, take it down and look for how it was put there. Then ask the list to remove the entry.

### EASM-THREAT-002: A ransomware group claims to have attacked you

* **Finding type:** `ransomware-claim`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** A post on a ransomware leak site in the last 90 days (RansomLook) gives the domain as the victim or names it in its text, or the victim's name, without words such as Inc or Ltd, is exactly the domain's own name or a configured brand word of four letters or more. Closed by hand.
* **Severity:** High when the post names the domain, Medium when only the name matches
* **Evidence:** RansomLook (posts on ransomware leak sites), downloaded and matched on this machine
* **Why it matters:** Ransomware groups list organisations they say they stole data from, usually days before publishing it. A real claim means someone had access to your network, and that customers, regulators and journalists may contact you soon.
* **What to do:** First check that the post is about your organisation and not one with a similar name. If it may be real, start your incident response: look for signs of intrusion and large outgoing transfers, preserve logs, and involve your legal, data-protection and insurance contacts. Do not contact the group or download the data yourself. If it is not about you, accept the risk with a note.

## Threat intelligence

### EASM-BRAND-001: A look-alike of your domain is registered

* **Finding type:** `lookalike-domain`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** A variation of the domain (see look-alike techniques), or a domain that contains a brand word or is one letter from a long one (brand watch: certificates issued in the last 30 days, from crt.sh, and an optional newly registered domains feed), is registered by someone else and accepts email or has a web address. Left out: names on the domain's own name servers, or whose name servers or mail servers are under the domain, or that point at its own web server; names served by parking or resale services; and names with neither mail nor web.
* **Severity:** Medium when it accepts email (MX), otherwise Low
* **Evidence:** DNS: a variation of your domain name (a typo, a similar-looking character, another ending) is registered by someone else and accepts email or has a web address. Parked or for-sale names and your own registrations are left out.
* **Why it matters:** Someone has registered a name that people could mistake for yours. These are used for phishing emails, fake login pages and intercepting mail sent to a mistyped address. A domain that accepts email is the more serious case.
* **What to do:** Find out who owns it (registration lookup). If it is yours, accept the risk so it stops being reported. If it is not, consider a takedown request through the registrar, block it in your mail and web filters, and brief staff about it. Consider registering the likeliest typos yourself.

### EASM-BRAND-002: Accounts at your domain appear in a data breach

* **Finding type:** `leaked-credentials`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** Have I Been Pwned lists accounts at the domain in a breach (API key required).
* **Severity:** High for 5 or more accounts in one breach, otherwise Medium
* **Evidence:** Have I Been Pwned domain search
* **Why it matters:** Email addresses at your domain were exposed in a breach of another service. If people reused that password for work accounts, attackers can sign in as them.
* **What to do:** Open your Have I Been Pwned domain dashboard to see which accounts are affected. Force a password reset for them, make sure two-factor sign-in is on, and remind staff not to reuse work passwords. Accept the risk once this has been done.

### EASM-BRAND-003: Public code mentions your domain next to secret-like words

* **Finding type:** `repo-exposure`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** GitHub code search finds the domain near words such as password, secret or token (token required).
* **Severity:** Medium
* **Evidence:** GitHub code search
* **Why it matters:** A public repository contains your domain name close to words such as password, secret or token. It may hold real credentials, internal addresses or configuration that helps an attacker. It is also often harmless, such as documentation or an example.
* **What to do:** Open the listed files. If they hold real secrets, change those secrets immediately (removing the file is not enough, because history is kept), then ask the owner or GitHub to take the repository down. If it is harmless, accept the risk with a note.

### EASM-BRAND-004: Look-alike site copies yours

* **Finding type:** `phishing-clone`
* **Collection:** Active: visits look-alike sites (separate switch)
* **Triggered when:** For each reported look-alike with a web address: its home page and /favicon.ico (HTTPS, then HTTP) are compared with those of the domain or www.
* **Severity:** High when the look-alike serves the same favicon (Shodan's MurmurHash3 hash) or a password field on a page with your title or name, Medium when only the page title matches
* **Evidence:** A visit to the look-alike's home page and icon, compared with your own site (optional)
* **Why it matters:** A domain that resembles yours serves your site icon, your page title, or a sign-in form under your name. That is the shape of a phishing site aimed at your staff or customers.
* **What to do:** Collect evidence (screenshots, the crt.sh entry), report the site to the registrar, the hosting provider and services such as Google Safe Browsing, block it in your filters, and warn the people it targets.

### EASM-BRAND-005: New certificate issued for a look-alike domain

* **Finding type:** `lookalike-tls-issued`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** Certificate Transparency (crt.sh) lists a still-valid certificate issued in the last 30 days for a reported look-alike (at most 10 look-alikes per scan).
* **Severity:** High (every reported look-alike accepts email or has a web address, see EASM-BRAND-001)
* **Evidence:** Certificate Transparency logs (crt.sh) for the look-alike domains already reported
* **Why it matters:** Someone obtained a publicly trusted certificate for a domain that resembles yours and accepts email or has a web address. Phishing sites need HTTPS to look genuine, so a fresh certificate usually means one is being set up.
* **What to do:** Look at the site and the certificate. If it impersonates you, report it to the registrar and hosting provider for takedown, block it in your mail and web filters, and warn staff and customers.

### EASM-BRAND-006: Internal package name could be published by anyone

* **Finding type:** `dependency-confusion`
* **Collection:** Active: the organisation's own web services, then npm and PyPI (separate switch)
* **Triggered when:** With active checks on: a package name found in the source maps of a site's own scripts (node_modules/...), its /package.json dependencies or its /requirements.txt does not exist on the public registry (npm or PyPI answers 404).
* **Severity:** High when the name does not exist on npm or PyPI; Medium for a scoped npm name (@scope/name), which is only claimable if the scope is not registered
* **Evidence:** Package names revealed by your own web services (source maps, package.json, requirements.txt), checked against npm and PyPI
* **Why it matters:** Your code uses a package name that does not exist on the public registry. An attacker who publishes a package with that name can get their code run on build servers and developers' machines that also look in the public registry (dependency confusion).
* **What to do:** Publish a placeholder under that name or reserve your npm scope, configure package managers to fetch internal packages only from your private registry, and stop serving source maps and package files from production sites.

### EASM-THREAT-003: Logins for your domain were stolen by malware

* **Finding type:** `infostealer-exposure`
* **Collection:** Passive: public sources (OSINT)
* **Triggered when:** Hudson Rock knows of at least one computer infected with password-stealing malware that held a login for the domain.
* **Severity:** High when staff logins are among them, Medium for customers' or users' logins only
* **Evidence:** Hudson Rock (free infostealer lookup)
* **Why it matters:** Password-stealing malware on someone's computer copied saved passwords and session cookies, including logins for your domain. Criminals trade these, and a stolen session cookie can get past two-factor sign-in. Many ransomware attacks start this way.
* **What to do:** For staff logins: reset the passwords and end every open session of the people affected, check the sign-in logs of the listed sites, and have the infected computer cleaned, including private ones used for work. Require phishing-resistant two-factor sign-in. For customers' logins: consider forced resets. Hudson Rock can name the accounts once you have shown that you own the domain.

## Data sources

Every external source the agent can use, whether it needs a key, what it is sent and which rules it feeds. Each one can be switched off in Settings, and System health shows whether it is working. Sources that publish a whole dataset are downloaded at most once a day (Tor: every 6 hours, slow-changing lists: weekly), checked before use, kept in the encrypted database, and the last good copy stays in use when a download fails.

| Source | Used for | Key | Sent to it | Default | Rules |
|---|---|---|---|---|---|
| crt.sh | Subdomain discovery (Certificate Transparency) | None | The domain name | On | Inventory; DNS-001...007 and every host-based rule |
| CertSpotter | Subdomain discovery (Certificate Transparency) | None (100 requests/hour) | The domain name | On | Inventory; a scan counts as complete when crt.sh or CertSpotter answered |
| HackerTarget | Subdomain discovery | None (about 50 requests/day) | The domain name | On | Inventory |
| urlscan.io | Subdomain discovery (public scans) | None | The domain name | On | Inventory |
| Wayback Machine | Subdomain discovery (archived URLs) | None | The domain name | On | Inventory |
| ip.thc.org | Subdomain discovery (passive DNS, certificates, scans) | None (up to 10 paced requests per domain) | The domain name | On | Inventory |
| Wayback Machine (archived files) | Web exposure: files from your hosts kept in the public archive | None | The domain name | On | WEB-013 |
| AlienVault OTX | Subdomain discovery (passive DNS) | Free key | The domain name | Off until a key is saved | Inventory |
| Anubis (jonlu.ca) | Subdomain discovery | None | The domain name | Off (blocks automated clients) | Inventory |
| Shodan DNS | Subdomain discovery | Shodan key (1 query credit per scan) | The domain name | Off | Inventory |
| VirusTotal | Subdomain discovery | Free key | The domain name | Off until a key is saved | Inventory |
| Public DNS resolvers (1.1.1.1, 8.8.8.8) | DNS | None | Host names | On | All DNS and email rules |
| DNS-over-HTTPS (Google, Cloudflare) | DNS fallback when port 53 is blocked | None | Host names | On | All DNS and email rules |
| Team Cymru | IP to network owner (DNS) | None | IP addresses | On | DNS-003 |
| RIPEstat | IP to network owner (fallback) | None | IP addresses | On | DNS-003 |
| RIPEstat (RPKI) | Whether the right network announces your addresses | None | Network blocks and their network number | On | DNS-014 |
| Cloud and CDN IP ranges (AWS, Google Cloud, Cloudflare, Fastly, Oracle Cloud, GitHub) | Reference download | None | Nothing (plain downloads) | On | EXP-001 skips CDN edges; findings name the hosting provider |
| RDAP (rdap.org) | Registration data | None | The domain name | On | DNS-006 |
| crt.sh brand watch | Look-alikes: certificates for new domains containing a brand word | None | The brand words (each domain's own name, plus any configured) | On when the look-alike check is on | BRAND-001, BRAND-005 |
| Newly registered domains feed | Look-alikes: a daily list of new domains | Your own licensed feed (optional key) | Nothing (the list is downloaded and matched locally) | Off until an address is saved | BRAND-001, BRAND-005 |
| Shodan InternetDB | Exposure intelligence | None | IP addresses | On | EXP-001...004 |
| Shodan API | Exposure intelligence | Shodan key | IP addresses | Off until a key is saved | EXP-001...004 |
| Censys | Exposure intelligence | Personal access token | IP addresses | Off until a token is saved | EXP-001 (an independent second source) |
| SANS Internet Storm Center | Reputation of your own addresses (attack reports) | None | IP addresses | On | EXP-003 (an independent second source to Shodan's tags) |
| Tor Project exit list | Reputation of your own addresses (download) | None | Nothing (plain download) | On | EXP-005 |
| CISA Known Exploited Vulnerabilities | Vulnerability intelligence (download) | None | Nothing (plain download) | On | EXP-002 severity and ordering |
| FIRST EPSS | Vulnerability intelligence | None | CVE identifiers | On | EXP-002 severity and ordering |
| Feodo Tracker (abuse.ch) | Threat list: botnet control servers (download) | None | Nothing (plain download) | On | THREAT-001 |
| Spamhaus DROP | Threat list: criminal networks (download) | None | Nothing (plain download) | On | THREAT-001 |
| Spamhaus DROP (IPv6) and ASN-DROP | Threat list: criminal IPv6 networks and network operators (downloads) | None | Nothing (plain downloads) | On | THREAT-001 |
| HaGeZi Threat Intelligence Feeds (mini) | Threat list: malware, phishing and scam domains (download) | None | Nothing (plain download) | On | THREAT-001, WEB-016 |
| C2IntelFeeds | Threat list: Cobalt Strike control servers (download) | None | Nothing (plain download) | Off (non-commercial use only) | THREAT-001 |
| Metasploit module list | Vulnerability intelligence: ready-made exploits (download) | None | Nothing (plain download) | On | EXP-002 severity and ordering |
| Nuclei CVE list | Vulnerability intelligence: what public scanners test for (download) | None | Nothing (plain download) | On | EXP-002 |
| Retire.js | Rules: JavaScript libraries with published holes (download) | None | Nothing (plain download) | On (with active checks) | WEB-015 |
| IPsum | Threat list: addresses on three or more blacklists (download) | None | Nothing (plain download) | On | EXP-003 (an independent second source to Shodan's tags) |
| RansomLook | Ransomware leak-site posts (download) | None | Nothing (plain download, matched on this machine) | On | THREAT-002 |
| OpenPhish community feed | Threat list: phishing pages (download) | None | Nothing (plain download) | Off (non-commercial use only) | THREAT-001 |
| Hudson Rock | Logins stolen by malware | None | The domain name | On | THREAT-003 |
| can-i-take-over-xyz fingerprints | Takeover intelligence (download) | None | Nothing (plain download) | On | DNS-001, DNS-007 |
| Have I Been Pwned | Leak monitoring | Paid key, verified domain | The domain name | Off until a key is saved | BRAND-002 |
| GitHub code search | Leak monitoring | Token | The domain name | Off until a token is saved | BRAND-003 |

## Detection tables

### Login portals and admin consoles (EASM-WEB-001)

Recognised on the home page by the product's page title or header, and at the product's own sign-in page when exposed-file checks are on. A match needs the product's wording, so a page that answers every path does not count.

| Product | Category | Severity | Where it is checked |
|---|---|---|---|
| Fortinet FortiGate SSL-VPN | Remote-access gateway | Medium | `/remote/login` |
| Palo Alto GlobalProtect | Remote-access gateway | Medium | `/global-protect/login.esp` |
| Ivanti / Pulse Connect Secure | Remote-access gateway | Medium | `/dana-na/auth/url_default/welcome.cgi` |
| Citrix Gateway (NetScaler) | Remote-access gateway | Medium | `/vpn/index.html` |
| Citrix Gateway (NetScaler) | Remote-access gateway | Medium | `/logon/LogonPoint/index.html` |
| Cisco ASA / AnyConnect | Remote-access gateway | Medium | `/+CSCOE+/logon.html` |
| SonicWall SSL-VPN | Remote-access gateway | Medium | `/cgi-bin/welcome` |
| Check Point Mobile Access | Remote-access gateway | Medium | `/sslvpn/Login/Login` |
| Microsoft RD Web Access | Remote-access gateway | Medium | `/RDWeb/Pages/en-US/login.aspx` |
| Outlook on the web (Exchange) | Webmail or single sign-on | Medium | `/owa/auth/logon.aspx` |
| AD FS sign-in | Webmail or single sign-on | Medium | `/adfs/ls/idpinitiatedsignon.aspx` |
| phpMyAdmin | Administration console | High | `/phpmyadmin/` |
| Apache Tomcat Manager | Administration console | High | `/manager/html` |
| Jenkins | Administration console | High | `/login` (or the `X-Jenkins` header on any page) |
| Webmin | Administration console | High | Home page |
| cPanel / WHM | Administration console | High | Home page |
| Plesk | Administration console | High | Home page |
| VMware vCenter / vSphere | Administration console | High | Home page |
| VMware ESXi Host Client | Administration console | High | Home page |
| Kubernetes Dashboard | Administration console | High | Home page |
| Portainer | Administration console | High | Home page |
| Rancher | Administration console | High | Home page |
| Argo CD | Administration console | High | Home page |
| MinIO Console | Administration console | High | Home page |
| RabbitMQ Management | Administration console | High | Home page |
| pfSense | Administration console | High | Home page |
| OPNsense | Administration console | High | Home page |
| MikroTik RouterOS | Administration console | High | Home page |
| Jupyter Notebook / Lab | Administration console | High | Home page |
| Grafana | Administration console | Medium | Home page |
| Kibana | Administration console | Medium | Home page |
| Prometheus | Administration console | Medium | Home page |
| Zabbix | Administration console | Medium | Home page |
| SonarQube | Administration console | Medium | Home page |
| GitLab (self-hosted) | Administration console | Medium | Home page |
| Jira / Confluence (self-hosted) | Administration console | Medium | Home page |
| Synology DiskStation | Administration console | Medium | Home page |
| QNAP QTS | Administration console | Medium | Home page |
| WordPress login | Website sign-in | Low | `/wp-login.php` |
| Joomla administrator | Website sign-in | Low | `/administrator/` |
| Drupal login | Website sign-in | Low | `/user/login` |

### Sensitive files and pages (EASM-WEB-002)

Each path is reported only when it answers 200 and its content passes the file's own test, so a site that answers every path with its home page produces nothing. Secret values are never copied into findings.

| Path | Severity | What it exposes |
|---|---|---|
| `/.git/HEAD` | High | a Git repository's HEAD file is readable, so source code and secrets can be downloaded |
| `/.git/config` | High | a Git repository's configuration is readable, so source code and secrets can be downloaded |
| `/.env` | High | an environment file with settings and likely passwords or keys is readable |
| `/wp-config.php.bak` | High | a backup of the WordPress configuration, with database credentials, is readable |
| `/actuator/env` | High | a Spring Boot management endpoint shows the application's environment and configuration |
| `/server-status` | Medium | the Apache status page is public and shows requests and clients |
| `/phpinfo.php` | Medium | a PHP information page is public and shows the server's configuration |
| `/.DS_Store` | Low | a macOS folder index file is public and lists file names on the server |
| `/.svn/wc.db` | High | a Subversion working-copy database is readable, so file names and often source code can be recovered |
| `/.hg/requires` | High | a Mercurial repository is readable, so source code and history can be downloaded |
| `/.htpasswd` | High | a web server password file is readable; its hashes can be cracked offline |
| `/.aws/credentials` | High | an AWS credentials file is readable |
| `/.npmrc` | High | an npm configuration file with a registry access token is readable |
| `/sftp-config.json` | High | an editor's SFTP deployment settings, with the server password, are readable |
| `/.vscode/sftp.json` | High | an editor's SFTP deployment settings, with the server password, are readable |
| `/web.config` | High | the IIS/ASP.NET configuration file is readable and may hold connection strings and keys |
| `/docker-compose.yml` | Medium | a Docker Compose file is readable; it maps the services and often holds passwords |
| `/backup.sql` | High | a database dump is downloadable |
| `/dump.sql` | High | a database dump is downloadable |
| `/.env.local` | High | an environment file with settings and likely passwords or keys is readable |
| `/.env.production` | High | an environment file with settings and likely passwords or keys is readable |
| `/.env.bak` | High | a backup of an environment file, with likely passwords or keys, is readable |
| `/wp-config.php~` | High | a backup of the WordPress configuration, with database credentials, is readable |
| `/wp-config.php.old` | High | a backup of the WordPress configuration, with database credentials, is readable |
| `/.git-credentials` | High | a Git credentials file, with the password or token of a code host, is readable |
| `/.docker/config.json` | High | a Docker configuration with registry credentials is readable |
| `/.kube/config` | High | a Kubernetes configuration with cluster credentials is readable |
| `/id_rsa` | High | a private SSH key is readable |
| `/.ssh/id_rsa` | High | a private SSH key is readable |
| `/terraform.tfstate` | High | a Terraform state file is readable; it describes the infrastructure and often holds passwords and keys |
| `/appsettings.json` | High | the ASP.NET Core settings file is readable and shows connection strings |
| `/backup.zip` | High | a backup archive is downloadable |
| `/backup.tar.gz` | High | a backup archive is downloadable |
| `/wp-content/debug.log` | Medium | the WordPress debug log is public and shows errors, paths and sometimes personal data |
| `/storage/logs/laravel.log` | Medium | the Laravel application log is public and shows errors, queries and sometimes passwords |
| `/adminer.php` | Medium | the Adminer database tool is public, so anyone can try to sign in to the database |
| `/actuator` | High | a Spring Boot management index offers a dump of the application's memory (heapdump), which holds passwords and session data |
| `/metrics` | Low | the application's internal metrics (Prometheus) are public and show its parts, versions and load |
| `/.mcp.json` | Medium | the settings of an AI coding assistant are readable; they name internal tools and often hold API keys |
| `/.cursor/mcp.json` | Medium | the settings of an AI coding assistant are readable; they name internal tools and often hold API keys |
| `/.env.dev` | High | an environment file with settings and likely passwords or keys is readable |
| `/.env.prod` | High | an environment file with settings and likely passwords or keys is readable |
| `/serviceAccountKey.json` | High | a Google Cloud service account key is readable |
| `/credentials.json` | High | a Google Cloud service account key is readable |
| `/config/database.yml` | High | the Ruby on Rails database settings, often with the password, are readable |
| `/wp-json/wp/v2/users` | Low | WordPress lists its authors' sign-in names, which helps attackers guess passwords |
| `/info.php` | Medium | a PHP information page is public and shows the server's configuration |
| `/server-info` | Medium | the Apache server-information page is public and shows modules and configuration |
| `/elmah.axd` | Medium | the ASP.NET error log is public and shows stack traces, and sometimes cookies and request data |
| `/trace.axd` | Medium | ASP.NET request tracing is public and shows request details, headers and session data |
| `/debug/pprof/` | Medium | the Go profiling endpoint is public: it reveals internals and can be used to load the server |
| `/crossdomain.xml` | Low | the Flash/Silverlight cross-domain policy allows any site to read responses as the visitor |

### Unsupported server software (EASM-WEB-014)

Reported from the day after the date.

| Product | Version | Support ends |
|---|---|---|
| PHP | 4 | 2008-08-07 |
| PHP | 5.0 | 2005-09-05 |
| PHP | 5.1 | 2006-08-24 |
| PHP | 5.2 | 2011-01-06 |
| PHP | 5.3 | 2014-08-14 |
| PHP | 5.4 | 2015-09-14 |
| PHP | 5.5 | 2016-07-21 |
| PHP | 5.6 | 2018-12-31 |
| PHP | 7.0 | 2019-01-10 |
| PHP | 7.1 | 2019-12-01 |
| PHP | 7.2 | 2020-11-30 |
| PHP | 7.3 | 2021-12-06 |
| PHP | 7.4 | 2022-11-28 |
| PHP | 8.0 | 2023-11-26 |
| PHP | 8.1 | 2025-12-31 |
| PHP | 8.2 | 2026-12-31 |
| PHP | 8.3 | 2027-12-31 |
| PHP | 8.4 | 2028-12-31 |
| Microsoft-IIS | 6.0 (Windows Server 2003) | 2015-07-14 |
| Microsoft-IIS | 7.0 (Windows Server 2008) | 2020-01-14 |
| Microsoft-IIS | 7.5 (Windows Server 2008 R2) | 2020-01-14 |
| Microsoft-IIS | 8.0 (Windows Server 2012) | 2023-10-10 |
| Microsoft-IIS | 8.5 (Windows Server 2012 R2) | 2023-10-10 |
| Apache | 1.3 | 2010-02-03 |
| Apache | 2.0 | 2013-07-10 |
| Apache | 2.2 | 2017-07-11 |
| OpenSSL | 0.9.8 | 2015-12-31 |
| OpenSSL | 1.0.0 | 2015-12-31 |
| OpenSSL | 1.0.1 | 2016-12-31 |
| OpenSSL | 1.0.2 | 2019-12-31 |
| OpenSSL | 1.1.0 | 2019-09-11 |
| OpenSSL | 1.1.1 | 2023-09-11 |

### Vulnerable JavaScript libraries (EASM-WEB-015)

| Library | Versions | Severity | Hole |
|---|---|---|---|
| jQuery | 1.0.3 up to, not including, 3.5.0 | medium | CVE-2020-11023: cross-site scripting, known to be exploited |
| jQuery UI | before 1.13.2 | low | CVE-2022-31160: cross-site scripting |
| Bootstrap | before 3.4.1 | low | CVE-2019-8331: cross-site scripting |
| Bootstrap | 4.0.0 up to, not including, 4.3.1 | low | CVE-2019-8331: cross-site scripting |
| AngularJS | before 1.8.0 | medium | CVE-2020-7676: cross-site scripting |
| Moment.js | 2.18.0 up to, not including, 2.29.4 | low | CVE-2022-31129: a long date can freeze the page |
| Lodash | before 4.17.21 | low | CVE-2021-23337: code injection through templates |
| Underscore.js | 1.3.2 up to, not including, 1.12.1 | low | CVE-2021-23358: code injection through templates |
| Handlebars | before 4.7.7 | medium | CVE-2021-23369: code injection through templates |
| DOMPurify | before 3.2.4 | medium | CVE-2025-26791: its cross-site scripting filter can be bypassed |
| TinyMCE | before 5.11.0 | medium | CVE-2024-38356: cross-site scripting |
| TinyMCE | 6.0.0 up to, not including, 6.8.4 | medium | CVE-2024-38356: cross-site scripting |
| TinyMCE | 7.0.0 up to, not including, 7.2.0 | medium | CVE-2024-38356: cross-site scripting |

With `retirejs_enabled` on, the rules of the [Retire.js](https://retirejs.github.io/retire.js/) project add about 70 more libraries and more recent holes. They are downloaded weekly; a hole it rates High or Critical is Medium here, others Low.

### AI services (EASM-EXP-011)

One GET each. Nothing is sent to a model.

| Path | Service | Severity |
|---|---|---|
| `/api/tags` | Ollama | High |
| `/v1/models` | an OpenAI-compatible model server (such as vLLM, LM Studio or LocalAI) | High |
| `/api/contents` | Jupyter without a password | High |
| `/api/version` | a Ray cluster dashboard | High |
| `/system_stats` | ComfyUI | High |
| `/ajax-api/2.0/mlflow/experiments/search?max_results=1` | an MLflow tracking server | High |
| `/collections` | a Qdrant vector database | High |
| `/v1/meta` | a Weaviate vector database | Medium |
| `/api/v2/heartbeat` | a Chroma vector database | Medium |

### API schema paths (EASM-WEB-006)

On hosts named like developer or test systems every one of these is Low.

| Path | Severity | What it exposes |
|---|---|---|
| `/swagger.json` | Low | an API description is public and maps every endpoint for an attacker |
| `/openapi.json` | Low | an API description is public and maps every endpoint for an attacker |
| `/v3/api-docs` | Low | an API description is public and maps every endpoint for an attacker |
| `/swagger-ui.html` | Medium | Swagger UI is public, so anyone can browse and call the API from the browser |
| `/swagger-ui/` | Medium | Swagger UI is public, so anyone can browse and call the API from the browser |
| `/api-docs/` | Medium | Swagger UI is public, so anyone can browse and call the API from the browser |
| `/graphql`, `/api/graphql` (POST of a read-only introspection query) | Medium | GraphQL introspection is enabled, so anyone can download the full schema |

### Datastore checks (EASM-EXP-006)

One request each, only to a port exposure data reports open on an address the active checks may reach.

| Port | Service |
|---|---|
| 21 | FTP |
| 2375 | Docker API |
| 5000 | Docker registry |
| 5601 | Kibana |
| 5984 | CouchDB |
| 6379 | Redis |
| 6443 | Kubernetes API server |
| 8123 | ClickHouse |
| 8500 | Consul |
| 8983 | Apache Solr |
| 9090 | Prometheus |
| 9200 | Elasticsearch |
| 10250 | Kubernetes kubelet |
| 10255 | Kubernetes kubelet (read-only port) |
| 11211 | Memcached |
| 27017 | MongoDB |

### Weak cipher suites (EASM-TLS-010)

| Code | Suite |
|---|---|
| `0x0001` | NULL (RSA_WITH_NULL_MD5) |
| `0x0002` | NULL (RSA_WITH_NULL_SHA) |
| `0x0003` | export (RSA_EXPORT_WITH_RC4_40_MD5) |
| `0x0004` | RC4 (RSA_WITH_RC4_128_MD5) |
| `0x0005` | RC4 (RSA_WITH_RC4_128_SHA) |
| `0x0006` | export (RSA_EXPORT_WITH_RC2_CBC_40_MD5) |
| `0x0008` | export (RSA_EXPORT_WITH_DES40_CBC_SHA) |
| `0x0009` | DES (RSA_WITH_DES_CBC_SHA) |
| `0x000A` | 3DES (RSA_WITH_3DES_EDE_CBC_SHA) |
| `0x0014` | export (DHE_RSA_EXPORT_WITH_DES40_CBC_SHA) |
| `0x0016` | 3DES (DHE_RSA_WITH_3DES_EDE_CBC_SHA) |
| `0x0018` | anonymous (DH_anon_WITH_RC4_128_MD5) |
| `0x001B` | anonymous (DH_anon_WITH_3DES_EDE_CBC_SHA) |
| `0x0034` | anonymous (DH_anon_WITH_AES_128_CBC_SHA) |
| `0x003A` | anonymous (DH_anon_WITH_AES_256_CBC_SHA) |
| `0x003B` | NULL (RSA_WITH_NULL_SHA256) |
| `0xC006` | NULL (ECDHE_ECDSA_WITH_NULL_SHA) |
| `0xC007` | RC4 (ECDHE_ECDSA_WITH_RC4_128_SHA) |
| `0xC008` | 3DES (ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA) |
| `0xC010` | NULL (ECDHE_RSA_WITH_NULL_SHA) |
| `0xC011` | RC4 (ECDHE_RSA_WITH_RC4_128_SHA) |
| `0xC012` | 3DES (ECDHE_RSA_WITH_3DES_EDE_CBC_SHA) |
| `0xC018` | anonymous (ECDH_anon_WITH_AES_128_CBC_SHA) |

### Spam blocklists (EASM-MAIL-018)

| Zone | List |
|---|---|
| `bl.spamcop.net` | SpamCop |
| `psbl.surriel.com` | PSBL |

### Cloud endpoints (EASM-CLOUD-006, EASM-CLOUD-007)

| Name contains or ends with | What it is | Rule |
|---|---|---|
| `.elb.amazonaws.com` | AWS Elastic Load Balancing | EASM-CLOUD-006 |
| `.trafficmanager.net` | Azure Traffic Manager | EASM-CLOUD-006 |
| `.azurefd.net` | Azure Front Door | EASM-CLOUD-006 |
| `.cloudapp.azure.com` | an Azure public IP / Application Gateway | EASM-CLOUD-006 |
| `.on.aws` | an AWS Lambda function URL | EASM-CLOUD-007 |
| `.execute-api.` | an AWS API Gateway endpoint | EASM-CLOUD-007 |
| `.run.app` | a Google Cloud Run service | EASM-CLOUD-007 |
| `.cloudfunctions.net` | a Google Cloud Function | EASM-CLOUD-007 |

### Secret formats (EASM-WEB-012)

Only formats that are secret by themselves are matched. The finding keeps the type, the token's public prefix, its length and a hash, never the value.

| Secret | Severity |
|---|---|
| a private key | High |
| an AWS access key ID | High |
| a Stripe live secret key | High |
| a GitHub token | High |
| a Slack token | High |
| a Slack webhook address | Medium |
| a SendGrid API key | High |
| an OpenAI API key | High |
| an Anthropic API key | High |
| a GitLab access token | High |
| an npm access token | High |
| a PyPI upload token | High |
| a Docker Hub access token | High |
| a Hugging Face token | High |
| a Groq API key | High |
| an xAI API key | High |
| a Perplexity API key | High |
| an Amazon Bedrock API key | High |
| a DigitalOcean token | High |
| a Databricks token | High |
| a HashiCorp Vault token | High |
| a Shopify access token | High |
| a Grafana service account token | High |
| an Atlassian API token | High |
| a Postman API key | High |
| a Notion token | High |
| a Linear API key | High |
| a Sentry user token | High |
| a RubyGems API key | High |
| a 1Password service account token | High |
| an Azure Storage account key | High |
| a Discord webhook address | Medium |
| a Microsoft Teams webhook address | Medium |
| a Google API key (check that it is restricted to your sites and the APIs you use) | Low |

### Cloud storage checked (EASM-CLOUD-001, EASM-CLOUD-002, EASM-CLOUD-008)

Found from DNS (a name that is an alias for the provider) and from links in the home page and the site's own scripts. One unauthenticated, read-only request each.

| Provider | Can be taken over when missing |
|---|---|
| Amazon S3 | Yes |
| Google Cloud Storage | Yes |
| DigitalOcean Spaces | Yes |
| Alibaba Cloud OSS | Yes |
| Azure Blob Storage | No |
| Firebase Storage | No |
| Firebase Realtime Database | No |

### Debug signs (EASM-WEB-008)

A path of "(made-up path)" means the error page for a page that does not exist.

| Path | Recognised by | Severity | What it means |
|---|---|---|---|
| `(made-up path)` | `Werkzeug Debugger` | High | the Werkzeug interactive debugger is switched on; anyone who reaches it can run code on the server |
| `(made-up path)` | `<code>DEBUG = True</code>` | High | the Django debug error page is switched on and shows settings, paths and request data |
| `(made-up path)` | `Whoops! There was an error.` | High | the Whoops debug error page is switched on and shows the environment and source code |
| `(made-up path)` | `Server Error in '/' Application` | Medium | the ASP.NET detailed error page is shown, with a stack trace and versions |
| `/_ignition/health-check` | `"can_execute_commands":true` | High | Laravel Ignition is reachable with debug commands enabled, which has allowed remote code execution (CVE-2021-3129) |
| `/_profiler/` | `Symfony Profiler` | High | the Symfony profiler is public and shows every request, with headers, cookies and configuration |

### Default pages (EASM-WEB-003)

| Page | Recognised by |
|---|---|
| nginx welcome page | `Welcome to nginx!` |
| Apache default page | `Apache2 Ubuntu Default Page` |
| Apache default page | `Apache2 Debian Default Page` |
| Apache test page | `Test Page for the Apache HTTP Server` |
| Apache test page | `Test Page for the HTTP Server on` |
| IIS default page | `IIS Windows Server` |
| IIS default page | `Welcome to Internet Information Services` |
| Tomcat default page | `If you're seeing this, you've successfully installed Tomcat` |
| Apache "It works!" page | `<html><body><h1>It works!</h1>` |
| Plesk default page | `Web Server's Default Page` |
| cPanel default page | `Default Web Site Page` |
| LiteSpeed default page | `Congratulations! Your website is up and running` |

### Risky ports (EASM-EXP-001)

Other open ports are recorded in the inventory but are not findings.

| Port | Service | Severity |
|---|---|---|
| 21 | FTP | Medium |
| 23 | Telnet | High |
| 69 | TFTP | Medium |
| 102 | Siemens S7 (industrial control) | High |
| 111 | RPC portmapper | Medium |
| 135 | MS-RPC | Medium |
| 137 | NetBIOS | Medium |
| 139 | NetBIOS | Medium |
| 161 | SNMP | Medium |
| 389 | LDAP | Medium |
| 445 | SMB | High |
| 502 | Modbus (industrial control) | High |
| 631 | Printer (IPP) | Medium |
| 873 | rsync | Medium |
| 1099 | Java RMI registry | High |
| 1433 | Microsoft SQL Server | High |
| 1521 | Oracle DB | High |
| 1723 | PPTP VPN | Medium |
| 1883 | MQTT broker | Medium |
| 2049 | NFS | High |
| 2375 | Docker API (unencrypted) | High |
| 2376 | Docker API (TLS) | Medium |
| 2379 | etcd | High |
| 3306 | MySQL | High |
| 3389 | RDP | High |
| 4786 | Cisco Smart Install | High |
| 4848 | GlassFish admin | Medium |
| 5432 | PostgreSQL | High |
| 5555 | Android Debug Bridge | High |
| 5601 | Kibana | Medium |
| 5900 | VNC | High |
| 5984 | CouchDB | High |
| 5985 | WinRM (HTTP) | Medium |
| 5986 | WinRM (HTTPS) | Medium |
| 6333 | Qdrant (AI vector database) | Medium |
| 6379 | Redis | High |
| 6443 | Kubernetes API server | Medium |
| 7001 | Oracle WebLogic | Medium |
| 8009 | Apache JServ (AJP) | Medium |
| 8086 | InfluxDB | Medium |
| 8188 | ComfyUI (AI images) | Medium |
| 8265 | Ray dashboard (AI cluster) | High |
| 8291 | MikroTik Winbox | Medium |
| 9042 | Cassandra | Medium |
| 9100 | Printer (JetDirect) | Medium |
| 9200 | Elasticsearch | High |
| 9300 | Elasticsearch transport | Medium |
| 10250 | Kubernetes kubelet API | High |
| 11211 | Memcached | High |
| 11434 | Ollama (AI models) | High |
| 19530 | Milvus (AI vector database) | Medium |
| 20000 | DNP3 (industrial control) | High |
| 27017 | MongoDB | High |
| 44818 | EtherNet/IP (industrial control) | High |

### Subdomain-takeover platforms (EASM-DNS-001)

A dangling CNAME to one of these is High, because anyone can claim the unused name there:

`agilecrm.com`, `azure-api.net`, `azurecontainer.io`, `azureedge.net`, `azurehdinsight.net`, `azurewebsites.net`, `bitbucket.io`, `blob.core.windows.net`, `cargocollective.com`, `cloudapp.azure.com`, `cloudapp.net`, `cloudfront.net`, `elasticbeanstalk.com`, `fastly.net`, `furyns.com`, `ghost.io`, `github.io`, `helpjuice.com`, `helpscoutdocs.com`, `herokuapp.com`, `herokudns.com`, `launchrock.com`, `myjetbrains.com`, `netlify.app`, `ngrok.io`, `pantheonsite.io`, `readme.io`, `s3-website`, `s3.amazonaws.com`, `servicebus.windows.net`, `smartjobboard.com`, `stats.pingdom.com`, `stats.uptimerobot.com`, `statuspage.io`, `surge.sh`, `trafficmanager.net`, `unbouncepages.com`, `vercel.app`, `wordpress.com`, `zendesk.com`

### DNS providers where anyone can create a zone (EASM-DNS-008)

A lame delegation to one of these is named in the finding, because the zone can be created there by anyone:

| Nameserver name contains | Provider |
|---|---|
| `.awsdns-` | Amazon Route 53 |
| `.azure-dns.` | Azure DNS |
| `.digitalocean.com` | DigitalOcean |
| `.googledomains.com` | Google Cloud DNS |
| `ns-cloud-` | Google Cloud DNS |
| `.linode.com` | Linode |
| `.dnsmadeeasy.com` | DNS Made Easy |
| `.dnsimple.com` | DNSimple |
| `.ns1.com` | NS1 |
| `.nsone.net` | NS1 |
| `.vultr.com` | Vultr |
| `.hetzner.com` | Hetzner |
| `.domaincontrol.com` | GoDaddy |
| `.cloudflare.com` | Cloudflare |

### CAA authorities (EASM-TLS-012)

A certificate is compared with CAA only when its issuer is recognised here; other issuers are never reported.

| Issuer name contains | Allowed by CAA identifiers |
|---|---|
| let's encrypt, isrg | `letsencrypt.org` |
| zerossl | `sectigo.com`, `zerossl.com` |
| sectigo, comodo, usertrust | `sectigo.com`, `comodoca.com`, `comodo.com`, `usertrust.com`, `trust-provider.com` |
| digicert, thawte, geotrust, rapidssl, symantec, encryption everywhere | `digicert.com`, `symantec.com`, `thawte.com`, `geotrust.com`, `rapidssl.com`, `digitalcertvalidation.com` |
| globalsign | `globalsign.com` |
| amazon | `amazon.com`, `amazontrust.com`, `awstrust.com`, `amazonaws.com` |
| google trust services | `pki.goog`, `google.com` |
| godaddy, starfield | `godaddy.com`, `starfieldtech.com` |
| entrust, affirmtrust | `entrust.net`, `affirmtrust.com` |
| ssl corporation, ssl.com | `ssl.com` |
| buypass | `buypass.com`, `buypass.no` |
| certum, asseco, unizeto | `certum.pl`, `certum.eu` |
| identrust | `identrust.com` |
| harica, hellenic academic | `harica.gr` |
| microsoft | `microsoft.com`, `digicert.com` |
| apple | `apple.com` |

### Managed datastores (EASM-CLOUD-003)

| DNS suffix | Service |
|---|---|
| `rds.amazonaws.com` | AWS RDS |
| `redshift.amazonaws.com` | AWS Redshift |
| `cache.amazonaws.com` | AWS ElastiCache |
| `docdb.amazonaws.com` | AWS DocumentDB |
| `es.amazonaws.com` | AWS OpenSearch |
| `database.windows.net` | Azure SQL |
| `postgres.database.azure.com` | Azure PostgreSQL |
| `mysql.database.azure.com` | Azure MySQL |
| `redis.cache.windows.net` | Azure Cache for Redis |
| `documents.azure.com` | Azure Cosmos DB |
| `mongodb.net` | MongoDB Atlas |
| `redislabs.com` | Redis Cloud |
| `redns.redis-cloud.com` | Redis Cloud |
| `found.io` | Elastic Cloud |
| `elastic-cloud.com` | Elastic Cloud |
| `es.io` | Elastic Cloud |
| `firebaseio.com` | Firebase Realtime Database |
| `supabase.co` | Supabase |
| `db.ondigitalocean.com` | DigitalOcean Managed DB |
| `neon.tech` | Neon Postgres |
| `cockroachlabs.cloud` | CockroachDB Cloud |
| `planetscale.com` | PlanetScale |

### DKIM selectors tried (EASM-MAIL-012, EASM-MAIL-024)

`default`, `google`, `selector1`, `selector2`, `k1`, `k2`, `k3`, `s1`, `s2`, `mail`, `dkim`, `smtp`, `mandrill`, `mxvault`, `everlytickey1`, `cm`, `zendesk1`, `mimecast20190104`

### Look-alike techniques (EASM-BRAND-001)

Variations are generated locally and only looked up in DNS:

* typos: a missing, repeated or swapped letter, a neighbouring key (QWERTY), a changed vowel, an added hyphen
* look-alike characters: o→0, l→1, l→i, i→1, i→l, m→rn, w→vv, rn→m, vv→w, cl→d, s→5, e→3, a→4, b→d, g→q, u→v, n→m
* Cyrillic homoglyphs (internationalised domain names): a→а, c→с, e→е, i→і, j→ј, o→о, p→р, s→ѕ, x→х, y→у
* added words (`name-word`, `word-name`, `nameword`): `login`, `secure`, `support`, `portal`, `online`, `mail`, `account`, `verify`, `pay`, `my`, `app`, `help`
* other endings: `.com`, `.net`, `.org`, `.co`, `.io`, `.app`, `.info`, `.biz`, `.online`, `.shop`, `.xyz`, `.site`, `.support`, `.cloud`, `.dev`

## Inventory signatures (not findings)

These identify the cloud and SaaS services the organisation uses, from DNS answers the scan already holds. New services raise an inventory event, not a finding.

### CNAME targets

| Match | Service | Category |
|---|---|---|
| `execute-api.` | AWS API Gateway | API & serverless |
| `lambda-url.` | AWS Lambda | API & serverless |
| `cloudfront.net` | AWS CloudFront | CDN & edge |
| `elb.amazonaws.com` | AWS Load Balancer | Cloud hosting |
| `elasticbeanstalk.com` | AWS Elastic Beanstalk | Cloud hosting |
| `s3.amazonaws.com` | AWS S3 | Database & storage |
| `amazonaws.com` | AWS | Cloud hosting |
| `azure-api.net` | Azure API Management | API & serverless |
| `azurewebsites.net` | Azure App Service | Cloud hosting |
| `azurefd.net` | Azure Front Door | CDN & edge |
| `azureedge.net` | Azure CDN | CDN & edge |
| `trafficmanager.net` | Azure Traffic Manager | Cloud hosting |
| `blob.core.windows.net` | Azure Blob Storage | Database & storage |
| `cloudapp.azure.com` | Azure VM | Cloud hosting |
| `azurecontainerapps.io` | Azure Container Apps | Cloud hosting |
| `cloudfunctions.net` | Google Cloud Functions | API & serverless |
| `run.app` | Google Cloud Run | API & serverless |
| `appspot.com` | Google App Engine | Cloud hosting |
| `storage.googleapis.com` | Google Cloud Storage | Database & storage |
| `web.app` | Firebase Hosting | Cloud hosting |
| `firebaseapp.com` | Firebase Hosting | Cloud hosting |
| `herokuapp.com` | Heroku | Cloud hosting |
| `netlify.app` | Netlify | Cloud hosting |
| `vercel.app` | Vercel | Cloud hosting |
| `github.io` | GitHub Pages | Developer platform |
| `pages.dev` | Cloudflare Pages | Cloud hosting |
| `workers.dev` | Cloudflare Workers | API & serverless |
| `fastly.net` | Fastly | CDN & edge |
| `akamaiedge.net` | Akamai | CDN & edge |
| `edgekey.net` | Akamai | CDN & edge |
| `digitaloceanspaces.com` | DigitalOcean Spaces | Database & storage |
| `ondigitalocean.app` | DigitalOcean App Platform | Cloud hosting |
| `zendesk.com` | Zendesk | Support & marketing |
| `freshdesk.com` | Freshdesk | Support & marketing |
| `statuspage.io` | Atlassian Statuspage | SaaS application |
| `atlassian.net` | Atlassian Cloud | SaaS application |
| `hubspot.net` | HubSpot | Support & marketing |
| `hs-sites.com` | HubSpot | Support & marketing |
| `mktoweb.com` | Marketo | Support & marketing |
| `salesforce.com` | Salesforce | SaaS application |
| `force.com` | Salesforce | SaaS application |
| `my.salesforce-sites.com` | Salesforce Sites | SaaS application |
| `shopify.com` | Shopify | SaaS application |
| `myshopify.com` | Shopify | SaaS application |
| `wpengine.com` | WP Engine | Cloud hosting |
| `readme.io` | ReadMe | SaaS application |
| `intercom.io` | Intercom | Support & marketing |
| `okta.com` | Okta | Identity & verification |
| `auth0.com` | Auth0 | Identity & verification |
| `sendgrid.net` | SendGrid | Email service |
| `mailgun.org` | Mailgun | Email service |
| `mcsv.net` | Mailchimp | Email service |
| `sharepoint.com` | Microsoft 365 SharePoint | SaaS application |
| `ghost.io` | Ghost | SaaS application |
| `pantheonsite.io` | Pantheon | Cloud hosting |
| `surge.sh` | Surge | Cloud hosting |
| `bitbucket.io` | Bitbucket Pages | Developer platform |
| `gitlab.io` | GitLab Pages | Developer platform |

### SPF include: domains

| Match | Service | Category |
|---|---|---|
| `_spf.google.com` | Google Workspace | Email service |
| `spf.protection.outlook.com` | Microsoft 365 Exchange | Email service |
| `sendgrid.net` | SendGrid | Email service |
| `mailgun.org` | Mailgun | Email service |
| `amazonses.com` | Amazon SES | Email service |
| `servers.mcsv.net` | Mailchimp | Email service |
| `mandrillapp.com` | Mandrill | Email service |
| `spf.mtasv.net` | Postmark | Email service |
| `mailjet.com` | Mailjet | Email service |
| `salesforce.com` | Salesforce | SaaS application |
| `zendesk.com` | Zendesk | Support & marketing |
| `hubspot.com` | HubSpot | Support & marketing |
| `freshdesk.com` | Freshdesk | Support & marketing |
| `_spf.atlassian.net` | Atlassian | SaaS application |
| `pphosted.com` | Proofpoint | Email service |
| `mimecast.com` | Mimecast | Email service |
| `zoho.com` | Zoho | SaaS application |
| `spf.sendinblue.com` | Brevo (Sendinblue) | Email service |
| `helpscoutemail.com` | Help Scout | Support & marketing |
| `intercom.io` | Intercom | Support & marketing |
| `servers.outlook.com` | Microsoft 365 | Email service |

### MX hosts

| Match | Service | Category |
|---|---|---|
| `google.com` | Google Workspace | Email service |
| `googlemail.com` | Google Workspace | Email service |
| `mail.protection.outlook.com` | Microsoft 365 Exchange | Email service |
| `pphosted.com` | Proofpoint | Email service |
| `mimecast.com` | Mimecast | Email service |
| `zoho.com` | Zoho Mail | Email service |
| `messagingengine.com` | Fastmail | Email service |
| `protonmail.ch` | Proton Mail | Email service |
| `barracudanetworks.com` | Barracuda | Email service |
| `mailgun.org` | Mailgun | Email service |

### Domain-verification TXT records

| Prefix | Service | Category |
|---|---|---|
| `google-site-verification=` | Google (Search Console / Workspace) | Identity & verification |
| `ms=ms` | Microsoft 365 | Identity & verification |
| `atlassian-domain-verification=` | Atlassian Cloud | SaaS application |
| `docusign=` | DocuSign | SaaS application |
| `facebook-domain-verification=` | Meta (Facebook) | Support & marketing |
| `apple-domain-verification=` | Apple Business | Identity & verification |
| `stripe-verification=` | Stripe | SaaS application |
| `slack-domain-verification=` | Slack | SaaS application |
| `zoom-domain-verification=` | Zoom | SaaS application |
| `adobe-idp-site-verification=` | Adobe | SaaS application |
| `onetrust-domain-verification=` | OneTrust | SaaS application |
| `dropbox-domain-verification=` | Dropbox | SaaS application |
| `shopify-verification-code=` | Shopify | SaaS application |
| `hubspot-developer-verification=` | HubSpot | Support & marketing |
| `miro-verification=` | Miro | SaaS application |
| `asana-verification=` | Asana | SaaS application |
| `canva-site-verification=` | Canva | SaaS application |
| `box-domain-verification=` | Box | SaaS application |
| `github-challenge-` | GitHub | Developer platform |
| `gitlab-pages-verification-code=` | GitLab | Developer platform |
| `figma-domain-verification=` | Figma | SaaS application |
| `notion-domain-verification=` | Notion | SaaS application |
| `smartsheet-site-validation=` | Smartsheet | SaaS application |
| `mongodb-site-verification=` | MongoDB Atlas | Database & storage |
| `cloudflare-verify` | Cloudflare | CDN & edge |
| `amazonses:` | Amazon SES | Email service |
| `openai-domain-verification=` | OpenAI | SaaS application |
| `anthropic-domain-verification-` | Anthropic | SaaS application |
| `postman-domain-verification=` | Postman | Developer platform |
| `airtable-verification=` | Airtable | SaaS application |
| `webexdomainverification.` | Cisco Webex | SaaS application |
