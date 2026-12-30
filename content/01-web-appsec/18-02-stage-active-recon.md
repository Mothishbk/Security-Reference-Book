<!-- status: done -->
## WEB-EH-02 · Stage 2 — Active Recon / Footprinting {#web-eh-02}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** confirm and expand what Stage 1 found by *lightly* touching the target: DNS records, subdomains, certificates, and the tech stack. First packets go out here.

| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **whois** | `FREE` `CLI` | registration, org, name-servers, contacts | `whois target.com` |
| **dig / nslookup** | `FREE` `CLI` | DNS records (A, MX, NS, TXT), zone attempts | `dig target.com any`, `dig axfr @ns1.target.com target.com` |
| **[dnsrecon](https://github.com/darkoperator/dnsrecon) / dnsenum / [fierce](https://github.com/mschwager/fierce)** | `FREE` `CLI` | brute-force & enumerate DNS/subdomains | `dnsrecon -d target.com` |
| **[Sublist3r](https://github.com/aboul3la/Sublist3r) / [amass](https://github.com/owasp-amass/amass)** | `FREE` `CLI` | subdomain discovery from many sources | `amass enum -d target.com` |
| **[crt.sh](https://crt.sh)** | `FREE` | subdomains via TLS-certificate transparency logs | browse `crt.sh/?q=%25.target.com` |
| **[VirusTotal](https://www.virustotal.com/gui/home/search)** | `FREE` | passive subdomains/resolutions | search the domain → **Details → Relations** |
| **[knockpy](https://github.com/guelfoweb/knockpy)** | `FREE` `CLI` | subdomain brute/enumeration | `knockpy target.com` |
| **Archive.org** (Wayback) | `FREE` | historical URLs & endpoints | pull old paths, then confirm each still exists |
| **GitHub search** | `FREE` | hostnames/secrets in code | search `"*.target.com"` and the org's repos |
| **[Netcraft](https://www.netcraft.com)** | `FREE` | site history, hosting, tech, uptime | site report for `target.com` |
| **[WhatWeb](https://github.com/urbanadventurer/WhatWeb) / [Wappalyzer](https://www.wappalyzer.com)** | `FREE` | fingerprint CMS, frameworks, server, JS libs | `whatweb https://target.com` |
| **[nmap](https://nmap.org)** (host discovery) | `FREE` `CLI` | which hosts in a range are alive | `nmap -sn 10.10.10.0/24` |

> **Web note:** build your scope list of live hosts + subdomains + tech here — it's the target list for [Testing by Technology](#web-part-27).
> **Red-team note:** stay quiet; prefer passive sources and rate-limited queries so you don't light up monitoring before you're ready.

**Next:** feed live hosts into [Stage 3 scanning](#web-eh-03).
