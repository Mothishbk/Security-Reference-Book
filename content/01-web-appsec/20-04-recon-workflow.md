<!-- status: done -->
## WEB-MTH-04 · Recon & discovery workflow {#web-mth-04}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Part of** [WEB-MTH-01 methodology](#web-mth-01) · **Feeds** [Testing by Functionality](#web-part-25) & [Testing by Technology](#web-part-27)

> **Why this page.** Before you test a feature you must *find* it. This is the recon phase of the engagement, in run order: scope → apex/org → subdomains → origin/WAF → live hosts & fingerprint → content/JS/API/param discovery → access tricks (403) → misconfig sweep → triage → monitor. The stack you fingerprint here picks your [Technology](#web-part-27) playbook; the features you discover pick your [Functionality](#web-part-25) playbook.

Source: *Advanced Web App Pentest Checklist* — Recon & Discovery. Ethic: **benign proof only — prove and stop.**

### Scope & run protocol
<span class="tag">`[AdvWebPentestChecklist]`</span>

*How every hunt starts — gate, scope, tagged UA, rate.  Benign proof only — prove and stop.*

#### 🟡 **P3** Gate before any active test
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** scope.md / program policy.

1. Confirm the asset is in scope (catch-all or listed ranges) and you can show it's theirs (their cert/ASN/app).
2. Anything you can't prove ownership of → 'can't tell' in tracking; do not test it.
3. Passive work (archives, JS parsing, API mapping, GraphQL introspection) can run on new assets; anything ACTIVE waits for a scope check.

**Confirm:** asset in scope + owned before active.

#### 🟡 **P3** Set the required User-Agent tag on EVERY tool
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** program policy (some mandate a tag, e.g. 'bugbounty <handle>').

1. UA="Mozilla/5.0 (bugbounty <handle>)" — set on gau/katana/ffuf/curl/httpx, all of them.
2. Keep the rate low; respect the program's limit.

**Confirm:** tagged UA + rate under limit on every request.

#### 🟡 **P3** Scope-driven run (recon.py --auto)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** the hunt folder (run/).

1. python recon.py <target> --auto chains passive+OSINT → recursive label-brute/permute (3 rounds) → active probe → adaptive content discovery → quick-hits → diff.
2. Outputs: run/urls/, run/content/<host>/, run/js/<host>/, run/features.md.

**Confirm:** features.md populated with High/Medium leads.

### Core checks (fingerprint → subdomains → content → secrets → metafiles)
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Information Gathering & Recon · 5 checks. Benign proof only — prove and stop.*

#### 🟡 **P3** Fingerprint the stack (server, framework, language, WAF)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Endpoint:** Response headers, cookies, error pages, favicon hash
> **Where to look:** Server/X-Powered-By/X-AspNet-Version headers, Set-Cookie names (JSESSIONID=Java, laravel_session=Laravel, .AspNet=.NET, connect.sid=Express), favicon.ico hash, 404/500 page style.

1. curl -sI https://target/ and read Server, X-Powered-By, Via, X-Cache, CF-Ray (Cloudflare).
2. Hash the favicon: curl -s https://target/favicon.ico | md5sum, then search shodan http.favicon.hash.
3. Use Wappalyzer / whatweb; map CDN+WAF (wafw00f).

**Confirm:** a named framework/version you can match to CVEs.  
**Escalate:** feeds every Tech/CMS section below — pick the matching product sheet.  
**Impact:** Drives the entire test plan; version-specific CVEs  
**Tools:** whatweb, wafw00f, Wappalyzer, shodan, nuclei -t technologies

#### 🟡 **P3** Enumerate subdomains & horizontal scope
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Endpoint:** Passive + active DNS, cert transparency
> **Where to look:** crt.sh, Amass/subfinder passive sources, CT logs, ASN ranges, reverse-DNS.

1. subfinder -d target -all -silent | anew subs.txt ; amass enum -passive -d target.
2. crt.sh '%25.target' for wildcard certs; parse SANs for internal names.
3. dnsx to resolve; httpx to probe live; screenshot with gowitness.

**Confirm:** live hosts outside the obvious www — dev/staging/admin panels.  
**Escalate:** forgotten staging boxes often skip auth / run debug (see Config).  
**Impact:** Expands attack surface; staging = soft targets  
**Tools:** subfinder, amass, crt.sh, dnsx, httpx, gowitness

#### 🟡 **P3** Content & endpoint discovery
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Endpoint:** Dir brute, JS parsing, wayback, params
> **Where to look:** robots.txt, sitemap.xml, /.well-known/, wayback URLs, inline + bundled JS, source maps.

1. gau/waybackurls target | anew urls.txt ; katana -jc for live crawl.
2. ffuf -w raft-large -u https://target/FUZZ for dirs/files; grab .js.map if present.
3. Parse JS with LinkFinder / nuclei -t exposures; pull API routes, keys, hidden params.
4. arjun / param-miner for hidden parameters.

**Confirm:** undocumented endpoints, API base paths, secrets in JS.  
**Escalate:** hidden admin/API routes -> Authorization & Injection tests.  
**Impact:** Reveals unlinked endpoints, keys, API surface  
**Tools:** gau, katana, ffuf, LinkFinder, arjun, nuclei

#### 🟡 **P3** Secrets & info leaks in client code / repos
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Endpoint:** JS bundles, GitHub, source maps, comments
> **Where to look:** bundled JS, .map files, HTML comments, GitHub orgs/members, S3 buckets, Postman/Swagger.

1. Recover source from .map (sourcemapper); grep for api_key, secret, token, Bearer, AKIA.
2. GitHub dorks: org name + 'password'/'api_key'; trufflehog on repos.
3. Look for exposed /swagger, /api-docs, /graphql introspection.

**Confirm:** a live credential, internal URL, or full API schema.  
**Escalate:** valid key -> direct access; schema -> API test plan.  
**Impact:** Leaked keys = instant access; schema = full API map  
**Tools:** trufflehog, sourcemapper, github-dorks, gf

#### 🟡 **P3** Metafiles & policy endpoints
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Endpoint:** robots, sitemap, security.txt, .well-known
> **Where to look:** /robots.txt, /sitemap.xml, /.well-known/security.txt, /humans.txt, /crossdomain.xml, /clientaccesspolicy.xml.

1. Fetch each; robots Disallow lines often point at sensitive paths.
2. crossdomain.xml with allow-access-from domain='*' = Flash/data CORS-style trust.

**Confirm:** disallowed admin paths, wildcard cross-domain policy.  
**Escalate:** listed paths feed Authorization tests.  
**Impact:** Points straight at the paths owners tried to hide  
**Tools:** curl, browser

### Layer A — apex / org discovery
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Wide-scope / red-team only (see Gate). Find apexes, owned IP space, acquisitions.  Benign proof only — prove and stop.*

#### 🟠 **P2** ASNs & owned IP space
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** bgp.he.net (search org name MANUALLY — CLI misses caps/comma variants), asrank.caida.org (related ASNs / subsidiaries), ARIN/RIPE RDAP for exact CIDRs.

1. Take every ASN with v4 prefixes; no prefixes = cloud-native, move on.
2. If the main domain is all cloud, run an all-records DNS lookup (dnschecker) — MX/NS often sit on the org's own ASN.

**Confirm:** owned CIDRs enumerated.

#### 🟠 **P2** Cert-scan & port-scan owned ranges
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** IP:443 across owned ranges.

1. Caduceus (faster than tlsx) — CN/O/SAN on every IP:443 surfaces apexes found nowhere else.
2. asnmap → naabu (top-1000) with -nmap-cli 'nmap -sV' (service scan only on open ports). Passive alt: smap (Shodan).
3. IP expansion: resolve known subs, cert-scan each /24 they live in, keep certs naming the target.

**Confirm:** new apexes/hosts from certs on owned IPs.

#### 🟠 **P2** Cloud cert search
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** cloud provider ranges; kaeferjaeger.gay monthly sni-ip-ranges dumps (AWS/Google/Azure/Oracle/DO).

1. grep the dumps with certgrep.py for certs naming the target (better than crt.sh, which paginates badly and skips self-signed/expired — those are interesting).
2. Continuous: Gungnir on CT logs → Discord; new certs often precede content — recheck at ~8/16/24h.

**Confirm:** cloud-hosted apexes/origins found.

#### 🟠 **P2** Acquisitions & subsidiaries
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** Crunchbase sub-orgs (check divestments), Tracxn (filter wholly owned), PitchBook, OCCRP Aleph / SEC CorpWatch, sec-api.io by ticker, plus a plain LLM question.

1. Verify each is still owned.
2. Set alerts (Google Alerts / RSS) for new acquisitions & features.

**Confirm:** owned acquisitions → re-run Layer A/B on each.

#### 🟡 **P3** Reverse WHOIS / DNS / DMARC
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** Whoxy (historical owner view — old registrant emails lead to earlier domains); PTR over owned ranges (prips | hakrevdns / zdns); _dmarc.<domain> rua/ruf mailbox.

1. Reverse-WHOIS pipe to httpx -title to drop parked domains.
2. Reverse-DMARC: find other domains reporting to the same mailbox.

**Confirm:** additional apexes tied to the org.

#### 🟡 **P3** Lower-fidelity link pivots
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** host.io (co-hosted/backlinks/redirects), BuiltWith (shared analytics IDs), CSP/crossdomain.xml domains (csprecon), unique copyright/ToS strings in search engines.

1. Expect parked & fan sites — verify ownership.

**Confirm:** verified new apexes only.

### Layer B — subdomain enumeration
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Every verified apex. Passive only finds published names — brute+permute find the juicy unlinked hosts.  Benign proof only — prove and stop.*

#### 🟠 **P2** Scrape passive sources
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** subfinder (-all, keys) + shosubgo + BBOT in parallel, sort -u; VirusTotal/SecurityTrails/OTX/certspotter/jldc via recon.py passive_sources().

1. OpenINTEL/Cisco Umbrella top-1M daily (Parquet, back to 2019) — pull, dedupe local DB, cron-refresh, grep per apex.
2. amass two-pass passive (enum -passive on the apex, then -df subs1.txt) — Orwa went 230→326.

**Confirm:** deduped passive sub list.

#### 🟠 **P2** GitHub (employees' personal repos = the gold)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** github-subdomains (gwen001, rate-limit backoff) with several tokens from separate accounts; scripts/ghdorks.py (domain + password/.env/.npmrc/id_rsa links).

1. The gold is employees' PERSONAL repos with work code, not the company org.
2. Pipe found repos into trufflehog; note naming patterns, tech stack, DB types, components for CVEs.

**Confirm:** subs + leaked hosts/creds (report creds, never use beyond read-only, only if allowed).

#### 🟠 **P2** Brute force + resolvers (dnsx)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** dnsx -d <root> -w <wordlist> -r <resolvers> (native brute, no massdns needed, works on Windows).

1. Wordlist: n0kovo_subdomains default; ~100k–3M for a normal run, full n0kovo / Assetnote best-dns (~9M) for big scope. Scale resolvers to the wordlist.
2. RESOLVERS matter more than size: default ~dozen built-ins rate-limit you → silent drops. Use trickest/resolvers-trusted (validated). Validate a big list with dnsvalidator if you need breadth.
3. Resolving != web server: pipe to httpx, port-scan the rest.

**Confirm:** resolved unlinked hosts (dev-7, internal-api, vpn2...).

#### 🟠 **P2** Recursive label-brute (Hussein Daher, 3 rounds)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** recon.py default --brute-rounds 3.

1. Split every known subdomain on '.' , collect sub-labels (drop apex), unique → a wordlist of names THIS org uses (internal codenames).
2. Feed labels to brute (dnsx -d root -w labels) AND permutation (alterx -l known -pp word=labels -enrich → sub-of-sub), resolve through the big trusted resolver list.
3. Fold new hits back in and repeat — round 2 learns from round 1, reaching sub-of-sub-of-sub. Stops early when a round finds nothing.

**Confirm:** depth hosts no generic list finds.

#### 🟡 **P3** Permutations
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** dnsgen / alterx on known subs → puredns/dnsx resolve.

1. Eyeball numbered patterns: cp456 → ranges, prod1 → dev1/prod2, admin1 → admin-portal.
2. Seed from historical OpenINTEL/Umbrella names; an LLM generating candidates from observed names works well.

**Confirm:** resolved permuted hosts.

#### 🟡 **P3** DNS TXT → SaaS tenants + takeover
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** _dmarc & TXT records list the SaaS the company uses (Atlassian, Notion, Stripe, Okta, Zendesk).

1. Guess branded tenants (company.atlassian.net, company.notion.site); check for dangling ones — compare error page AND page source vs a random non-existent tenant.
2. Subdomain takeover pays most if you build fingerprints others don't check yet.

**Confirm:** a claimable tenant / dangling CNAME.

### Shodan pivots & origin-IP / WAF evasion
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Find clones/origins behind the CDN. Same app on a sibling host = same bugs without the WAF/ACL.  Benign proof only — prove and stop.*

#### 🟠 **P2** Cert / title / favicon pivots
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** Shodan (needs SHODAN_API_KEY). Passive.

1. Cert: ssl.cert.subject.CN:"<domain>" (add 200), ssl:"<Company Legal Name>", org:"<Org>", asn:<ASN>.
2. Title (Hussein): http.title:"<exact title>" of each main app — same title on an unknown IP = clone/staging/origin.
3. Favicon (Orwa): get hash (favicon-hash.kmsec.uk / httpx -favicon) → http.favicon.hash:<hash>.
4. Tech on same certs: ssl.cert.subject.CN:"<domain>" http.title:"IIS" | "X-Jenkins" | "Index of /" | product:"Apache Tomcat".

**Confirm:** in-scope IP matching target cert/title/favicon/body.

#### 🟠 **P2** Pull Shodan hits without false positives
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. shodan download --limit 1000 res.json.gz '<DORK>'
2. shodan parse --fields ip_str,port --separator ' ' res.json.gz | awk '{print $1":"$2}' > shodan-hits.txt
3. httpx -l shodan-hits.txt -title -sc -server -td -threads 10 — keep only IPs whose live response matches the target.

**Confirm:** logged verified hits (recon/<target>/logs/A11_shodan.txt).

#### 🔴 **P1** Clone-before-403 (Orwa P1 pattern)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** any host/path returning 403/401.

1. Do NOT conclude 'protected'. Search Shodan (title/favicon/cert) or guess uat/dev/subtest/www1/origin- for the SAME app.
2. Test the clone/sibling — same bugs, no WAF/ACL (Orwa's wp-content/mysql.sql P1 was on subtest.domain).
3. If no clone → hand to the bypass-matrix (method/header/path tree).

**Confirm:** the bug reproduces on the clone without the WAF.

#### 🟠 **P2** Origin IP & test-through
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** A11 cert/title/favicon hits, historical DNS (SecurityTrails), FOFA/Censys, origin./direct. names, clone hosts.

1. Confirm: curl -sk https://<ip>/ -H 'Host: <domain>' — if it answers 200 with real content (while another Host gives 400/404), it's the origin.
2. Test through it: Burp Match-and-Replace (or a hosts entry) so the browser keeps the real Host but connects to the origin.
3. Report 'origin exposed / WAF bypass' only if the program counts it — usually it's a path to the real bug.

**Confirm:** real app served from the origin IP.

#### 🟡 **P3** WAF-tolerance tricks (confirm real bugs only, if allowed)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. A param that 403s on etc/passwd may accept base64 (L2V0Yy9wYXNzd2Q=) when the app decodes base64.
2. Akamai can pass a request carrying a very large number of parameters (only if WAF-bypass testing is allowed; say so in the report).
3. /etc/passwd filtered? /e?c/?asswd, /e*c/*asswd, /??c/?asswd (where input reaches a shell glob).

**Confirm:** the underlying bug, not evasion for its own sake.

### Layer C — live hosts, ports & fingerprint
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Probe, catch extra ports, tell edge-403 from app-403, fingerprint the stack.  Benign proof only — prove and stop.*

#### 🟠 **P2** httpx probe (Orwa's port list)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** recon.py --active.

1. Ports 80,443,8080,8443,4443,8888 plus 81,3000,3001,8000,9000,9443,10000. Status, title, length, server, tech, ASN, IP, CDN, body hash, follow redirects, random UA, ~15 threads.
2. Akamai/Cloudflare-heavy: run in small chunks.

**Confirm:** live-host table with tech/title.

#### 🔴 **P1** Odd/extra ports = their own host
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** 8443/10000/3000/9000...

1. Treat each as its own host: fingerprint, fuzz, check for admin/debug panels. Most hunters only hit 80/443.
2. The $40k chain started on admin.target:8443 that returned 404 at /.

**Confirm:** panels/apps on non-standard ports.

#### 🟠 **P2** Edge 403 vs app 403
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** every 403/401.

1. Edge 403 (AkamaiGHost 'Access Denied' + reference number, Cloudflare block page) → STOP; content discovery there just gets you banned.
2. App-served 403 (Apache/nginx/app error) → the app lives on another path: do content discovery + 403 bypass there.
3. recon.py warns when >30% responses are blocks (rate-limited — wait, drop to 5 threads, or change egress IP).

**Confirm:** classify the block before fuzzing.

#### 🟠 **P2** Fingerprint the stack (C8)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** headers, cookies (JSESSIONID/PHPSESSID/connect.sid/laravel_session), meta generators, forced 404/500 error pages, JS libs+versions, CMS paths (/wp-content/, /sites/default/), favicon.

1. Write recon/<target>/tech.md (product → version → hosts); copy to run/tech.md.
2. Each product → its Tech/CMS page here for product-specific tests.

**Confirm:** product+version mapped per host → CVE map.

#### 🟡 **P3** Screenshots for triage
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** recon.py --screenshots / gowitness / EyeWitness.

1. Bulk-open the shortlist; key on subdomain name → title → screenshot.

**Confirm:** visual shortlist of High hosts.

### Deep content discovery
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Archives first, then tech-matched brute with recursion. Most unauth bugs start in hidden paths.  Benign proof only — prove and stop.*

#### 🟠 **P2** Gather every known URL first (passive)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** Wayback + Common Crawl + AlienVault + URLScan + VirusTotal.

1. gau --threads 5 --subs <domain> | anew run/urls/<domain>.txt ; waymore -i <domain> -mode U.
2. Mine: grep interesting ext (json|js|map|env|bak|sql|zip|config|log...); unfurl -u keys → params.txt; unfurl -u path → paths.txt.
3. Freebies per host: /robots.txt, /sitemap.xml (nested), /.well-known/security.txt, /humans.txt, /crossdomain.xml, /clientaccesspolicy.xml.

**Confirm:** removed-but-live routes & old API versions surfaced.

#### 🟠 **P2** Active crawl (authenticated when possible)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** katana (passive proxying misses 20-40%).

1. katana -u https://host -H "User-Agent: $UA" -jc -kf all -d 4 -c 10 -rl 20 -H "Cookie: <session>".
2. -headless catches lazy-loaded SPA chunks CLI spiders miss.

**Confirm:** crawl output + JS chunk list.

#### 🟠 **P2** Directory & file brute (tech-matched, recurse)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** ffuf against the host's custom 404.

1. ffuf -u https://host/FUZZ -w <list> -mc 200,201,204,301,302,307,401,403,405 -ac -recursion -recursion-depth 2 -t 10.
2. Wordlists: Assetnote tech lists (httparchive_apiroutes, httparchive_<ext>, swagger*, graphql, <framework>); SecLists raft-*-lowercase (IIS), Common-DB-Backups, quickhits; OneListForAll micro; TARGET-DERIVED (words from this target's own URLs/JS — highest signal).
3. Extensions per tech: .php/.phps (PHP), .aspx/.asmx/.ashx/.config/.dll (IIS), .jsp/.do/.action (Java), .rb/.erb (Rails).

**Confirm:** real paths past the soft-404 (use -ac + -fs/-fw).

#### 🔴 **P1** Response handling
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. App-level 404 (app answered, nothing there) → keep discovering.
2. App 403 → recurse inside + try 403 bypass.
3. 405 → path exists, try other methods. 401 → exists + auth-gated, note + recurse.
4. A 404 root isn't dead — fuzz below it and below every empty 200.

**Confirm:** leads written to run/features.md.

### Deep JavaScript analysis
<span class="tag">`[AdvWebPentestChecklist]`</span>

*The richest unauth surface on SPAs — the whole client API map ships in JS.  Benign proof only — prove and stop.*

#### 🟠 **P2** Collect every JS file
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** crawl + archives + live page + inline <script> + service workers (/sw.js, /service-worker.js) + webpack chunk maps (main.*.js references every lazy chunk by hash).

1. grep -Ei '.js(?|$)' katana.txt urls.txt | sort -u > js-urls.txt.
2. Fetch all at low rate with tagged UA; parse the webpack map to enumerate the rest.

**Confirm:** full JS corpus on disk.

#### 🔴 **P1** Reconstruct source (source maps)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** append .map to every JS URL; try /static/js/*.js.map; check dev/uat/qa hosts and OLDER build IDs (archives).

1. for u in js-urls: curl -o /dev/null -w "%{http_code}
2. 𝑢
3. .
4. 𝑚
5. 𝑎
6. 𝑝
7. "
8. u.map""u.map" | grep ^200.
9. source-map-explorer / unwebpack-sourcemap to recover the commented tree; js-beautify + LLM rename for dense bundles.

**Confirm:** original source recovered.

#### 🟠 **P2** Extract endpoints with redundancy
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. jsluice urls files/*.js (AST — URL+method+params+headers); jsluice secrets; xnLinkFinder -i files -sf host.
2. Grep high-signal: fetch(/axios/XMLHttpRequest/.ajax/baseURL/apiUrl/API_BASE; React Router path:/element:/lazy(import; Angular loadChildren; Next NEXT_DATA /_next/data/*.json.
3. GraphQL: query /mutation /gql` , persisted-op hashes, operationName, /graphql → feed API page.
4. WebSocket wss://, postMessage, DOM sinks (innerHTML/dangerouslySetInnerHTML/eval/document.write) → DOM-XSS leads.

**Confirm:** endpoint + route + param map before you have an account.

#### 🔴 **P1** Client config objects & secrets
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** window.__ENV / __CONFIG / INITIAL_STATE / process.env.* left inlined (leak API keys, tenant IDs, feature flags, internal hostnames — how krak.app PUBLIC_ENV keys surfaced).

1. trufflehog filesystem files --only-verified ; gitleaks detect --no-git -s files.
2. Role/permission/feature-flag names, /admin /internal /debug /beta isAdmin can_* *_token — map privileged surface.
3. Verify minimally, report immediately (exposed creds are an explicit P2 on many programs). Never exercise a live secret beyond a read-only check — hand real use to the user.

**Confirm:** a verified secret or privileged route.

### API schema & GraphQL discovery
<span class="tag">`[AdvWebPentestChecklist]`</span>

*A schema = the full endpoint list + params + auth model.  Benign proof only — prove and stop.*

#### 🟠 **P2** OpenAPI / Swagger
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** /swagger.json, /swagger/v1/swagger.json, /openapi.json, /api-docs, /v2/api-docs, /swagger-ui.html, /redoc, /.well-known/openapi.

1. Pull the schema → full endpoints + params + auth model.

**Confirm:** schema retrieved → feed Authorization/Input tests.

#### 🔴 **P1** GraphQL introspection (or field-suggestion when off)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** /graphql, /api/graphql, /v1/graphql.

1. Send an introspection query; if on, dump with graphql-voyager.
2. If OFF, use clairvoyance (field suggestion) to recover the schema anyway.
3. Map queries/mutations, then test authz PER FIELD (per-resolver authz is often missed).

**Confirm:** schema mapped; test BOLA/BFLA/injection per field.

#### 🟡 **P3** gRPC-web / tRPC / JSON-RPC
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** /trpc, /rpc, batch endpoints referenced in the JS.

1. Identify the RPC style and enumerate methods.

**Confirm:** RPC method list → authz tests.

### Parameter discovery
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Targeted, not spray. Seed from the target's own params first.  Benign proof only — prove and stop.*

#### 🟠 **P2** Arjun / x8 on dynamic endpoints
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** endpoints that look dynamic (search, export, redirect, file, id).

1. arjun -u "https://host/endpoint" -m GET,POST --headers "User-Agent: $UA".
2. Or x8 with a small high-signal list: debug,test,admin,internal,preview,token,next,url,redirect,file,id,callback.
3. Seed from the target's own params (archives) first — real, least likely blocked.

**Confirm:** hidden params found.

#### 🟠 **P2** Empty-200 → fuzz param names with a valid value pinned
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** a named endpoint returning empty 200.

1. It works, you're missing a param — fuzz param NAMES with a known-valid value pinned so a correct hit can't be missed.

**Confirm:** the param that changes the response.

#### 🟠 **P2** Map params to bug classes
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. redirect_uri/next/url → open redirect / SSRF; id/uuid → IDOR; file/path/template → traversal/LFI/SSTI; debug/admin → info.

**Confirm:** each param routed to its class page.

### 403 bypass
<span class="tag">`[AdvWebPentestChecklist]`</span>

*App-served 403 only, never the CDN/WAF block page.  Benign proof only — prove and stop.*

#### 🔴 **P1** Path tricks
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. //path, /./path, /path/., /path/, /path%2f, /path?, /path#, /path..;/, /%2e/path, double/triple URL-encode, case flips, add .json/.css.

**Confirm:** 200 / content via a variant.

#### 🔴 **P1** Header tricks
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. X-Original-URL: /path, X-Rewrite-URL: /path, X-Forwarded-For: 127.0.0.1, X-Forwarded-Host, X-Custom-IP-Authorization: 127.0.0.1, X-Host.

**Confirm:** the gated path returns content.

#### 🟠 **P2** Method / proto
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Verb tampering (GET→POST/PUT/TRACE), HTTP/1.0 vs HTTP/2 downgrade.
2. Tooling: nomore403 (most complete), Burp/Caido 403-bypass extensions.
3. Distinguish edge 403 (block + ref number — stop) from app 403 (worth bypassing).

**Confirm:** reproducible access to the gated area.

### Quick-hits misconfig sweep
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Cheap, every live host (100-500 paths) — many are findings on their own.  Benign proof only — prove and stop.*

#### 🟠 **P2** Exposed VCS / config / secrets
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** references/quick-hits.txt on every live host each run (not full brute).

1. .git/HEAD, .env, /.svn/, /.DS_Store, /config.json, /backup.zip, /dump.sql, /.aws/credentials.
2. Spring: /actuator, /actuator/env, /actuator/heapdump. IIS: /trace.axd, /elmah.axd.
3. CI/IaC: /.gitlab-ci.yml, /Jenkinsfile, /Dockerfile, /docker-compose.yml. Also /debug, /server-status, /phpinfo.php.

**Confirm:** readable sensitive file → confirm, screenshot, report (often direct P2/P3).

### IIS / ASP.NET deep dive
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Trigger: Microsoft-IIS / X-AspNet-Version / __VIEWSTATE / .aspx. ACTIVE.  Benign proof only — prove and stop.*

#### 🟠 **P2** Short-name (8.3) enumeration
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** shortscan https://host/ or the IIS Tilde Enumeration Burp ext; nuclei fuzzing/iis-shortname.

1. Re-run on EVERY directory that returns 200/301/401/403, not only / (e.g. /admin/, /test/).

**Confirm:** leaked 8.3 names (DESKTOP~1.ZIP, DS_STO~1).

#### 🟠 **P2** Complete the names
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. For DESKTOP~1.ZIP fuzz desktopFUZZ.zip, desktop-FUZZ.zip, desktop_FUZZ.zip, desktop%20FUZZ.zip; for DS_STO~1 fuzz ds_stoFUZZ.
2. GitHub code search path:/ds_sto, LLM for completions, or Intruder 0-100000 for dated backups.
3. Orwa: ADMIN~1.ZIP → admin_backup.zip (source, creds, machineKey, unauth upload); UTILIT~1.DLL → decompiled → AWS keys.

**Confirm:** a real backup/DLL/config retrieved.

#### 🟠 **P2** Don't skip 403 folders + debug handlers
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. WebServices/, xml/, obj/, bin/, App_Data/ often hold build output — fuzz inside with .dll .xml .asmx .config .json .zip .svc .ashx .aspx (lowercase lists; IIS is case-insensitive).
2. Debug: trace.axd, elmah.axd, web.config, Views/web.config, appsettings*.json, connectionstrings.config, global.asax.
3. Session trick: fuzz again with an unauth ASP.NET_SessionId cookie set — some apps let any session reach authed endpoints.

**Confirm:** build output / config / listing reached.

#### 🔴 **P1** machineKey → ViewState RCE
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **Where:** machineKey in web.config or a recovered backup.

1. ViewState deserialization is RCE. Prove the key is valid (AspDotNetWrapper / Blacklist3r) and hand to the user.
2. Never send a gadget payload without explicit program permission.

**Confirm:** valid machineKey (stop there).

### Triage — where to look first
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Key on subdomain name → page title → screenshots. Priorities depend on the goal.  Benign proof only — prove and stop.*

#### 🟠 **P2** Score & shortlist
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Bug bounty: custom apps (comparison/shop/portal), old CSS, outdated copyright footers, default server pages, basic-auth prompts, custom logins, app-level 404s.
2. Red team: webmail/autodiscover, SSO/OAuth/ADFS portals (cred stuffing), VPN/IT appliances (Ivanti/Cisco/Fortinet/Palo Alto/Citrix — steady CVE flow).
3. Ignore parked domains and plain redirects to the main site.

**Confirm:** ranked High list.

#### 🟠 **P2** High vs Low
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. HIGH: env/admin names (dev/stg/uat/internal/admin/jenkins), app-level 404s, 401/403 panels, SSO/ADFS portals, redirect params, unusual ports, notable tech, standalone apps, acquisitions nobody hunts, new certs.
2. LOW: redirects to the main site, parked domains, CDN default 403s, marketing pages.
3. Write attack-surface.md: one line per High item — why + which bug classes first.

**Confirm:** features.md + attack-surface.md ready for the harness.

### Continuous monitoring
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Point-in-time recon finds what everyone finds. Assets change — catch them.  Benign proof only — prove and stop.*

#### 🟠 **P2** Daily diff run
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Cron recon.py @apexes.txt --active --quickhits --diff daily (hourly on favourites); read only NEW.md: new hosts, changed pages, changed JS, new params.
2. Quick-hits list (100-500 paths) on every live host each run.

**Confirm:** NEW.md reviewed; a 404 host that became an app / a CI box briefly without auth is caught.

#### 🟠 **P2** CT-log & revisit
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Gungnir on CT logs for brand-new certs; recheck content at ~8/16/24h (certs precede content).
2. Notify via Discord/Telegram; send new assets to passive analysis automatically; active waits for a scope check.
3. run/revisit.md: park every panel you couldn't crack — re-test monthly (new JS/functions/backups).

**Confirm:** monitoring + revisit cadence in place.

### Recon decision tree
<span class="tag">`[AdvWebPentestChecklist]`</span>

*Recon is an OODA loop — react to each result, don't just dump tool output.  Benign proof only — prove and stop.*

#### 🟠 **P2** Signal → do this
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. SEE 403/401 → find the clone/sibling (Shodan title/favicon/cert, or uat/dev/www1/origin-) and test THAT; no clone → bypass matrix.
2. SEE 404 at / → keep + fuzz (no default doc ≠ empty host); a dir appears → recurse.
3. SEE odd port → its own host: fingerprint, fuzz, admin/debug panels.
4. SEE a JS bundle → read it: routes/role-flags → leads; param names → fuzz values; key → validate read-only.
5. SEE empty 200 on a named endpoint → fuzz param NAMES with a valid value pinned.
6. SEE limited file read → read framework config (web.xml/web.config/.env) → discover more routes.
7. SEE IIS/ASP.NET → C11 (short-names → backups/DLLs → 403 folders → session trick → machineKey).
8. SEE a cert/org/ASN → pivot to apexes/origins; new apex → re-run subdomain layer.
9. FIND any bug → immediately sweep every sibling/clone/origin/other-app for the same bug (shared code). One bug is a template, not a finish line.

**Confirm:** every signal routed to the next move.
