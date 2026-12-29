<!-- status: done -->
## WEB-EH-05 · Stage 5 — Vulnerability Analysis {#web-eh-05}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** match what you enumerated to **known weaknesses** — CVEs, misconfigurations, missing patches — and decide what's worth exploiting.

| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[searchsploit / Exploit-DB](https://www.exploit-db.com)** | `FREE` `CLI` | find public exploits for a product/version | `searchsploit apache 2.4.49` |
| **[Nmap vuln scripts](https://nmap.org/nsedoc/categories/vuln.html)** | `FREE` `CLI` | scripted vuln checks | `nmap --script vuln target` |
| **[Nuclei](https://github.com/projectdiscovery/nuclei)** | `FREE` `CLI` | fast template-based vuln/exposure scanner | `nuclei -u https://target -t cves/` |
| **[Nessus](https://www.tenable.com/products/nessus)** | `FREE`/`PAID` | full authenticated vuln scanner (infra) | scan the host → triage Critical/High findings |
| **[OpenVAS / Greenbone](https://www.greenbone.net)** | `FREE` | open-source vuln scanner | run a full-and-fast scan, export the report |
| **[Burp Suite Scanner](https://portswigger.net/burp)** | `PAID` (Pro) | automated web-app vuln scan | passive+active scan the mapped site |
| **[OWASP ZAP](https://www.zaproxy.org)** | `FREE` | free web-app scanner/proxy | spider + active scan the target |

> **Don't trust scanners blindly.** They flag *candidates*. Confirm each finding manually before you call it a vulnerability — false positives waste time and false negatives miss the real bug. Rank by exploitability + impact, not scanner severity alone.

**Web:** cross-check candidates against the [Hunting Library](#web-hunt-01) and the right family page. **Next:** [Stage 6 exploitation](#web-eh-06).
