<!-- status: done -->
## WEB-BB-02 · Per-target testing workflow {#web-bb-02}

> <span class="tag">`[BugBounty]`</span> · **Goal** a repeatable loop to run on **every** in-scope subdomain so you don't miss anything. *Source: course notes, "Step 1–3" workflow [[R1]](#web-ref-01).*

### Step 1 — for each subdomain, gather
| Stage | Tools / action |
|---|---|
| **Identify technology first** | [Wappalyzer](https://www.wappalyzer.com) / [WhatWeb](https://github.com/urbanadventurer/WhatWeb) / `nikto -h` / BuiltWith — *knowing the stack decides everything you test next* |
| **WAF detection** | [wafw00f](https://github.com/EnableSecurity/wafw00f); also send a test payload and watch how the server behaves / what the cookies do |
| **Content discovery** | [ffuf](https://github.com/ffuf/ffuf) / [dirb](https://github.com/v0re/dirb) / [gobuster](https://github.com/OJ/gobuster) / dirbuster |
| **Vulnerability scan** | [nuclei](https://github.com/projectdiscovery/nuclei) |
| **Sensitive-info search** | search engines for exposed `DB / php / js / xls / pdf`; add the keyword **"Confidential"** and look for passwords, login pages, parameters, reports, invoices |
| **Dark-web leaks** | check for leaked data tied to the target (see [Stage 1 breach tools](#web-eh-01)) |

### Step 2 — parameters & spider
Find parameters and **spider each subdomain** to map every endpoint and input. Parameters are where most injection/IDOR bugs live.

### Step 3 — test against OWASP Top 10
Walk the [OWASP Top 10](#web-fnd-05) / WSTG checklist against what you mapped — use [Testing by Functionality](#web-part-25) for the per-feature playbooks and the [Hunting Library](#web-hunt-01) for payloads.

### If you find leaked credentials
If recon surfaced a leaked user/pass, verify it (in scope) and then run the usual access-control and OWASP checks as that user — this often unlocks IDOR/BOLA and privilege issues.

### Reflected vs stored (quick mental model)
- **Reflected** — your input is echoed in the current response/URL/session (easy to spot).
- **Stored** — your input is saved server-side and served later to others (riskier, harder to find).
Finding the **injection point** (which form/field, and how it renders in the HTML source) is step one for any injection — see [XSS](#web-cli-01) / [injection family](#web-part-3).

**Next:** choose the right [program & disclosure path](#web-bb-03) before you start reporting.
