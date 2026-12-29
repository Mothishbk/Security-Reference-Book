<!-- status: done -->
# Part 9 · Interview bank (consolidated) {#web-part-9}
<a id="web-int-01"></a>

Deduplicated from your Question Bank, Answer Sheet (52 Qs), QA Sheet (79 Qs) and the cheat sheets. Each topic's full model answer lives on its page; this is the drill list with pointers. Tags: [VERIFIED] checked · [ASSUMED] judgement · [UNVERIFIED] not checked.

## Core web vulnerabilities
- **SQLi — walk through + fix** → [INJ-01](#web-inj-01). Types (in-band/blind/OOB), `admin'--`, prepared statements.
- **Blind & second-order SQLi** → [INJ-01](#web-inj-01). Boolean vs time; store-now-fire-later.
- **NoSQL / LDAP / ORM injection** → [INJ-02](#web-inj-02) / [INJ-03](#web-inj-03) / [INJ-04](#web-inj-04).
- **XSS types + remediation** → [CLI-01](#web-cli-01). Reflected/stored/DOM; output encoding + CSP + HttpOnly.
- **CSRF, and how a token stops it** → [CLI-02](#web-cli-02).
- **XSS vs CSRF vs SSRF** → "XSS = a script runs (browser); CSRF = a forged request sent with the cookie (client); SSRF = the server fetches an attacker URL. **C**SRF hits the **C**lient, **S**SRF hits the **S**erver."
- **SSRF + cloud metadata (Capital One)** → [SRV-02](#web-srv-02).
- **Broken Access Control / IDOR; IDOR vs privilege escalation** → [IAM-03](#web-iam-03).
- **XXE + remediation** → [INJ-07](#web-inj-07).
- **JWT 3 parts + attacks** → [IAM-04](#web-iam-04).
- **OAuth main vulnerability** → [IAM-02](#web-iam-02).
- **Clickjacking / CORS / Host header / CSWSH / business logic / info disclosure / auth flaws** → [CLI-03](#web-cli-03) / [CLI-04](#web-cli-04) / [SRV-05](#web-srv-05) / [CLI-05](#web-cli-05) / [LOG-01](#web-log-01) / [SRV-08](#web-srv-08) / [IAM-01](#web-iam-01).
- **SSTI — confirm safely** → [INJ-06](#web-inj-06). `{{7*7}}`→`49`→RCE.
- **Mass assignment · CSV/formula injection · truncation** → Mass assignment: API takes extra fields (`role:admin`) — allow-list fields, make sensitive ones read-only (API3:2023). CSV injection: a cell starting `= + - @` runs as a spreadsheet formula when an admin opens the export — prefix with `'` on export. Truncation → [LOG-07](#web-log-07).

## Fundamentals, crypto & OWASP
- **OWASP Top 10 (2025) + remediations; what changed from 2021** → [FND-05](#web-fnd-05).
- **Authentication vs authorization** → [FND-01](#web-fnd-01).
- **Encryption vs encoding vs hashing; why hash passwords; is Base64 encryption** → [FND-04](#web-fnd-04).
- **Same-Origin Policy and what its misuse enables** → [FND-02](#web-fnd-02).
- **Source → Sink → Sanitizer** → [FND-03](#web-fnd-03).
- **Threat vs vulnerability vs risk; inherent vs residual risk** → "Threat = who/what; vulnerability = the weakness; exploit = the method; risk = likelihood × impact. Inherent = before controls; residual = after controls (never zero) → accept/reduce/transfer/avoid." (Parking lot — Network/VAPT stream.)
- **STRIDE / threat modeling (design phase); SDLC phases for SAST/DAST** → see Parking lot (DevSecOps stream).

## Methodology & tooling
- **How to pentest a URL; endpoints; WSTG vs CEH phases** → [MTH-01](#web-mth-01).
- **SAST vs DAST vs SCA; why all three; which tool catches what** → [Part 8](#web-sop-02) + Parking lot (AppSec stream).
- **Burp Repeater / Intruder / Collaborator; ZAP vs Burp; sync vs async API testing** → see Parking lot (AppSec stream); CSWSH/Collaborator cross-ref [CLI-05](#web-cli-05).

## Scenario questions (lead with the verdict)
- **SAST flagged SQLi, dev says false positive** → trace source→sink; confirm with DAST; record the decision with a written reason. [INJ-01](#web-inj-01) + [Part 8](#web-sop-02).
- **Clean in SAST but breached** → dependency (SCA), misconfig (DAST/IaC), or logic/access (manual). [Part 8](#web-sop-02).
- **ZAP found nothing — secure?** → DAST only tests what it reaches (AJAX spider, authenticated scan, API import). [Part 8](#web-sop-02).
- **Scans slow every PR** → fast checks on PR, heavy scans nightly, gate on new highs, start in warn mode. (Parking lot — DevSecOps.)

> The two closing lines for any web interview: **(1) fix the root cause, don't block-list — allow-list what you trust; (2) no single tool catches everything — defence in depth.**
