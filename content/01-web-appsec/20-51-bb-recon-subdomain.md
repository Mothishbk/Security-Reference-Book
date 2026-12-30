<!-- status: done -->
## WEB-BB-01 · Recon & subdomain enumeration {#web-bb-01}

> <span class="tag">`[BugBounty]`</span> · *Web bug-bounty method — part of [Methodology & Recon](#web-part-2).* **Goal** turn a program's scope into a concrete list of live hosts, subdomains, and endpoints to test. Builds on [Stage 1 OSINT](#web-eh-01) and [Stage 2 active recon](#web-eh-02). *Source: course notes [[R1]](#web-ref-01).*

### First: read the scope correctly
- **`target.com/*`** — only that domain/directory is in scope → focus on content discovery there, **not** subdomain enumeration.
- **`*.target.com`** — subdomains are in scope → do full subdomain enumeration, then test each.
- If the program already gives a subdomain list, test those; otherwise enumerate. Always check the page source and walk the linked pages first.

### Subdomain enumeration — sources (run several, then merge & dedupe)
| Source | What you do |
|---|---|
| **[crt.sh](https://crt.sh)** | certificate-transparency logs → `%25.target.com` for subdomains |
| **[VirusTotal](https://www.virustotal.com/gui/home/search)** | search the domain → **Details → Relations** tab for subdomains/resolutions |
| **Google** | `site:target.com` (and `-site:www.target.com` to surface others) |
| **GitHub** | search `"*.target.com"` (and org repos) for hostnames in code/config |
| **Archive.org** (Wayback) | pull historical URLs — then confirm each page still exists |
| **[Sublist3r](https://github.com/aboul3la/Sublist3r)** | multi-source subdomain enumeration (`sublist3r -d target.com`) |
| **[knockpy](https://github.com/guelfoweb/knockpy)** | subdomain brute/enumeration (`knockpy target.com`) |
| **[amass](https://github.com/owasp-amass/amass)** | deep multi-source enum (`amass enum -d target.com`) — see Stage 2 |

### GitHub & dork recon
- **GitHub dorking** → hunt leaked secrets/hostnames; automate with **[GitDorker](https://github.com/obheda12/GitDorker)** *(your note flags it as possibly dated — still useful; also watch recent "GitHub dorks bug bounty" videos)*.
- **Google dorking** → see [WEB-BAS-03](#web-bas-03) for operators.
- **Open cloud buckets** → look for exposed **S3 / GCS / Azure / Firebase** buckets (search the org name + bucket patterns). Method guide: [Everything about cloud-bucket hacking](https://medium.com/@anas-nady/everything-about-cloud-bucket-hacking-s3-gcs-azure-firebase-c027e9441ff9).

### Fingerprint & triage helpers
- **[OWASP favicon database](https://archive.owasp.org/index.php/OWASP_favicon_database)** — map a site's favicon hash to the framework/product behind it.
- **[pagespeed.web.dev](https://pagespeed.web.dev/)** — quick tech/perf signals on a target.
- **[hacktricks.io](https://book.hacktricks.xyz)** — the go-to reference for "how do I test X" once you've found a service.

### Automate the boring part
To open/check many URLs at once, use a small script or a Firefox extension that opens multiple URLs in tabs — don't paste them one by one.

> **Deliverable:** at the end of recon, you should be able to **write a short intelligence report** on the target — domains, subdomains, tech stack, exposed assets, leaked data — before you test a single bug. Practice this on one target now.

**Next:** run the repeatable [per-target workflow](#web-bb-02) on each live subdomain.
