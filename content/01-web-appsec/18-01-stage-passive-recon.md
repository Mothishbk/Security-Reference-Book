<!-- status: done -->
## WEB-EH-01 · Stage 1 — Passive Recon & Threat Intelligence (OSINT) {#web-eh-01}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** learn as much as possible about the target **without sending a single packet at it** — you query third parties, not the target. Stealthy, and (for indexed public data) legal.

**What you're collecting:** domains & subdomains · IP ranges & exposed services · employee names, emails and the email format · tech stack · leaked credentials & breach exposure · physical sites (for red team). Feeds every later stage.

### Search & dorking
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[Google advanced search](https://www.google.com)** | `FREE` | precision queries with operators | `site:target.com filetype:pdf`, `intitle:`, `inurl:`, `"exact"`, `-exclude` — see [WEB-BAS-03](#web-bas-03) |
| **[GHDB](https://www.exploit-db.com/google-hacking-database)** (Google Hacking DB, Exploit-DB) | `FREE` | a library of ready-made dorks that expose logins, configs, cameras, errors | copy a dork, swap in `site:target.com`, run it |
| **[BigBountyRecon](https://github.com/Viralmaniar/BigBountyRecon)** | `FREE` `CLI` | fires 58+ dorks/lookups at one domain | `point it at target.com` → review the exposed-file / panel hits |

### Internet-wide asset discovery
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[Shodan.io](https://www.shodan.io)** | `FREE`/`PAID` | search engine for internet-connected devices & banners | `hostname:target.com`, `org:"Target Inc"`, `port:` — find exposed RDP, DBs, cameras, old services |
| **[Censys](https://search.censys.io)** | `FREE`/`PAID` | internet-wide host + TLS-certificate scan data | search certs for `target.com` to discover subdomains & related IPs |

### People, email & company intel
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[theHarvester](https://github.com/laramies/theHarvester)** | `FREE` `CLI` | pull emails, subdomains, hosts, names from public sources | `theHarvester -d target.com -b all` |
| **[Maltego](https://www.maltego.com)** | `FREE`/`PAID` | visual link-analysis; "transforms" expand a node into related data | drop in a domain → run transforms → map people↔emails↔hosts |
| **[Hunter.io](https://hunter.io)** | `FREE`/`PAID` | find email addresses for a domain + the pattern | look up `target.com` → learn `{first}.{last}@target.com` |
| **[Email Dossier](https://centralops.net/co/EmailDossier.aspx)** (centralops) | `FREE` | verify an email is real/deliverable | paste an address → check MX + SMTP validation before phishing/spray |
| **[Glassdoor](https://www.glassdoor.com)** | `FREE` | employee reviews leak tech stack, tools, org structure, culture | read reviews for named software, VPNs, "we use X" → target intel |
| **[Crunchbase](https://www.crunchbase.com)** | `FREE`/`PAID` | company funding, acquisitions, org & key people | map parent/subsidiary domains and leadership names |
| **[Semrush](https://www.semrush.com)** | `PAID` | SEO/competitive intel — subdomains, tech, traffic footprint | enumerate subdomains & third-party services from the marketing footprint |
| **[Google Maps](https://maps.google.com) / [Earth](https://earth.google.com)** | `FREE` | physical recon (buildings, entrances, Wi-Fi vantage) | **red team:** scout site layout, parking, badge-in doors before a physical/social op |

### Breach & dark-web exposure (threat intel)
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[HaveIBeenPwned](https://haveibeenpwned.com)** | `FREE` | is this email/domain in known breaches? | check target emails → flag accounts likely to reuse leaked passwords |
| **[Dehashed](https://www.dehashed.com)** | `PAID` | searchable breach-credential database | search `domain:target.com` → harvest leaked user:pass pairs (then password-spray *in scope only*) |
| **[IntelligenceX](https://intelx.io)** | `FREE`/`PAID` | search engine for leaks, pastes, dark-web, documents | query a domain/email/selector for exposed data (advanced, paid tiers deeper) |
| **[SOCRadar](https://socradar.io)** | `FREE`/`PAID` | threat-intel & digital-risk platform | pull the target's external attack surface + dark-web chatter |
| **DeXpose** | `FREE`/`PAID` | dark-web & breach exposure monitoring | monitor the target domain for fresh leaked credentials/mentions · *confirm the official URL before use* |

> ⚠ **Where legality turns.** *Finding* indexed, public data is legal. **Using** leaked credentials, accessing exposed services, or touching anyone outside your signed scope is not. Collect in stage 1; act only within the Rules of Engagement.

### The launchpads (start here, not with one tool)
- **[inteltechniques.com/tools](https://inteltechniques.com/tools/)** (Michael Bazzell) — the recommended OSINT search hub: pre-built forms query many sources at once.
- **[osintframework.com](https://osintframework.com)** — a tree of tools organised by what you have (email / username / domain / IP / phone).
- **[BigBountyRecon](https://github.com/Viralmaniar/BigBountyRecon)** `CLI` — fires 58+ dorks/lookups at a single target domain to kick off broad passive recon fast.

### Where this leads
Everything you found — subdomains, IPs, email format, leaked creds — becomes the input list for [Stage 2 active recon](#web-eh-02) and, for web, the [recon workflow](#web-mth-04).
