<!-- status: done -->
## WEB-BB-05 · Practice, tools & learning {#web-bb-05}

> <span class="tag">`[BugBounty]`</span> · **Goal** where to practice safely and who to learn from. *Source: course notes [[R1]](#web-ref-01); full links in [References](#web-ref-01).*

### Practice targets (safe, legal)
- **OWASP bWAPP** — "buggy web app", deliberately vulnerable for practising every OWASP category.
- **OWASP Broken Web Apps / other deliberately-vulnerable apps** — for A1 Injection and the rest.
- **A1 Injection drill:** find the injection point (a form/input field) → insert a payload to see if it's **reflected or stored** → check how it rendered in the HTML source. That source-view habit is the core skill.

### Tools worth knowing
| Tool | Use |
|---|---|
| **[Exploit-DB](https://www.exploit-db.com)** | clear exploit write-ups — use during the exploit stage |
| **[Vulners](https://vulners.com)** | vulnerability/CVE search |
| **[Nuclei](https://github.com/projectdiscovery/nuclei)** | template-based vuln scanning |
| **[Commix](https://github.com/commixproject/commix)** | automated OS-command-injection testing |
| **Depix** [(original)](https://github.com/beurtschipper/Depix) · [(ilila/DepixForTest)](https://github.com/ilila/DepixForTest) | recover text/passwords from pixelated screenshots |
| **User-Agent Switcher** | browser extension to test per-device behaviour |

### People & channels to learn from
- **Jason Haddix** — "Bug Bounty OSINT" talk; his methodology is a classic.
- **[NahamSec](https://www.youtube.com/@NahamSec)** — bug-bounty content & live hunts.
- **[The XSS Rat](https://www.youtube.com/@theXSSrat)** — methodology, source of the IDOR playbook above.
- **[cyberbugscybersecure](https://www.youtube.com/@cyberbugscybersecure)** — walkthroughs.
- **Bug-bounty POCs on YouTube** — GitHub-leaks POC, S3 / Azure / GCP bucket POCs — watch to learn the methodology.
- GitHub profiles to follow: **[Cryillic](https://github.com/Cryillic)**, **[s0cm0nkey](https://github.com/s0cm0nkey)**, **[reddelexc](https://github.com/reddelexc)**.
- Methodology repos: **[m0chan/BugBounty](https://github.com/m0chan/BugBounty)** · **[reddelexc/hackerone-reports](https://github.com/reddelexc/hackerone-reports)** — read 3–5 of these disclosure reports a day.

> **Habit:** read 3–5 disclosure reports daily; identify each target's technology first; keep a notes file per target.

**See also:** the red-team / network pages folded into the [10-Stage arsenal](#web-part-18), and the full [References](#web-ref-01).
