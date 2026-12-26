# What each data source asks for

CyberSoar EASM is free software (MIT), but it asks services that other people run, and **their terms apply to you, not only the program's licence**. Several free services limit commercial use. Whether using them to watch your own organisation counts as commercial is for you to check with the service. If you sell a service built on this program, assume you need permission or a paid plan.

This is a summary to save you time, last checked on 25 December 2026. It is not legal advice, terms change, and the linked page decides. Each source can be switched off in **Settings**. What each one receives and which rules it feeds is in [RULES.md](RULES.md#data-sources).

## Sources known to limit commercial use

| Source | Default | What its operator says |
|---|---|---|
| Shodan InternetDB | On | Free for non-commercial use. It may be used at a company, but not to build a product that is sold ([announcement](https://blog.shodan.io/introducing-the-internetdb-api/)) |
| urlscan.io | On | Everyday security work is fine. Contact them before large volumes or use in a commercial offering ([FAQ](https://www.urlscan.io/docs/faq/)) |
| RIPEstat | On (network owner as a fallback; route check) | Commercial use, such as paid services or products based on it, is restricted ([terms](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/)) |
| SANS Internet Storm Center | On | Non-commercial licence, with credit to the source ([data access](https://isc.sans.edu/researchfeed.html)). Using it to help secure your own network is allowed, commercial or not; reselling it is not ([2025 note](https://isc.sans.edu/diary.html?date=2025-02-04)) |
| C2IntelFeeds | Off | CC BY-NC-SA 4.0: non-commercial use only, with credit ([repository](https://github.com/drb-ra/C2IntelFeeds)) |
| OpenPhish community feed | Off | The free feed is for non-commercial use ([terms](https://openphish.com/terms.html)) |
| VirusTotal (free key) | Off until a key is saved | The public API must not be used in commercial products or services ([getting started](https://docs.virustotal.com/reference/getting-started)) |
| Censys (free account) | Off until a token is saved | Free accounts may not be used for any commercial purpose, including internal business purposes ([terms](https://censys.com/terms-of-service/)) |

## Sources free for any use, with credit

| Source | Default | What its operator says |
|---|---|---|
| RansomLook | On | CC BY 4.0: any use, commercial too, with credit ([licence](https://github.com/RansomLook/RansomLook#usage-of-the-api-and-license)). The agent keeps only group, name, date and the domains named, and credits it on the page |
| Spamhaus DROP, DROP v6 and ASN-DROP | On | Free for everyone, with credit to The Spamhaus Project ([DROP](https://www.spamhaus.org/drop/terms/)) |
| Feodo Tracker (abuse.ch) | On | CC0: commercial and non-commercial use without limits ([blocklist](https://feodotracker.abuse.ch/blocklist/)) |
| HaGeZi Threat Intelligence Feeds (mini) | On | GPL-3.0 ([repository](https://github.com/hagezi/dns-blocklists)). The agent downloads it from there; it is not part of the program |
| Metasploit module list (Rapid7) | On | BSD 3-Clause ([repository](https://github.com/rapid7/metasploit-framework)). Only names, ratings and CVE numbers are read, never an exploit |
| Nuclei templates CVE list (ProjectDiscovery) | On | MIT ([repository](https://github.com/projectdiscovery/nuclei-templates)). Only the CVE numbers are read |
| Retire.js | On | Apache 2.0 ([repository](https://github.com/RetireJS/retire.js)) |
| IPsum | On | Unlicense, public domain ([repository](https://github.com/stamparm/ipsum)). It is built from other public blacklists |

## Sources not checked

For the others (crt.sh, CertSpotter, HackerTarget, ip.thc.org, Subdomain Center, ThreatMiner, Common Crawl, RapidDNS, Wayback Machine, AlienVault OTX, Team Cymru, RDAP, Have I Been Pwned, Hudson Rock, GitHub, FIRST EPSS and the reference downloads) no statement was confirmed for this page. That does not mean there are no limits: read the service's own terms if you use it at work.

Corrections are welcome as an issue or a pull request, with a link to the service's own page.
