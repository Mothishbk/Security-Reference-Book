<!-- status: done -->
## WEB-MTH-03 · Engagement toolkit (templates) {#web-mth-03}

> **Level** Intermediate · **Prereqs** [WEB-MTH-01 · WSTG method](#web-mth-01) · **Goal** run an authorised test to professional deliverables — scope it, prove it, write it up, retest it.

### At a glance
This page is the **"do a real engagement" layer**: the paperwork and output a client actually pays for. The topic pages tell you *how to find* a bug; this tells you how to **scope, record, score, report and retest** it like a senior would. Copy the templates and fill them in.

### 1. Before you touch anything — scope & Rules of Engagement
Never send a single request until this is agreed **in writing**.

- **Authorisation:** signed scope/RoE from someone empowered to authorise it. No sign-off → no test.
- **Targets (in scope):** exact domains, IPs, URLs, apps, APIs, accounts. List them.
- **Out of scope:** domains, subdomains, third-party/SaaS, prod data stores, anything not listed.
- **Allowed actions:** is active exploitation allowed, or proof-of-concept only? Is DoS/load testing permitted? (Usually **no**.)
- **Windows:** test dates/hours; change-freeze or maintenance windows to avoid.
- **Test data & accounts:** who provides the two+ test accounts (needed for access-control tests); no testing with real customer accounts.
- **Data handling:** what you may view/copy; where evidence is stored; how it's destroyed after; PII rules.
- **Comms & escalation:** who to call if you find a critical/live compromise, hit prod impact, or see signs of a prior breach. Agree a "stop and call" trigger.
- **Retest:** is a retest of fixes included, and by when.

> ⚠ **If you find evidence of an existing compromise, stop and escalate** per the RoE — do not keep testing through it.

### 2. Finding template (one per issue)
```text
[ID]        WEBAPP-001
Title       <Vuln> in <feature> (<endpoint>)
Severity    <Critical/High/Med/Low>  |  CVSS 3.1 <score> (<vector>)
Affected    <URL + method>, <param/field>, <environment>
CWE / WSTG  CWE-<n> / WSTG-<AREA>-<n>
Summary     1–2 sentences: what it is and why it matters here.
Impact      Business impact in this app (what an attacker gains).
Steps to    1. ...
reproduce   2. ...  (exact requests/payloads; benign PoC only)
Evidence    <screenshot/response excerpt/Collaborator hit> — redact secrets.
Remediation <specific fix for THIS stack> + reference.
Retest      <date> — <Open/Fixed/Partially fixed>.
```

### 3. CVSS 3.1 — ready vectors
Score is the common language; always include the **vector string**, not just the number.

| Scenario | Vector | Base |
|---|---|---|
| Unauth RCE | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| Unauth SQLi (full DB read) | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 Critical |
| IDOR (read another user) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | 6.5 Medium |
| Reflected XSS | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 Medium |
| Stored XSS (admin context) | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N` | 9.0 Critical |
| CSRF (state change) | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` | 6.5 Medium |
| SSRF → internal/metadata | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` | 8.5 High |
| Info disclosure (verbose errors) | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 Medium |

Adjust the metrics to the real case; **check the CPE** for the exact affected versions. Severity bands: Critical 9.0+ · High 7.0+ · Medium 4.0+ · Low 0.1+.

### 4. Report skeleton
1. **Executive summary** — plain-English risk picture for non-technical readers; counts by severity; top 3 risks.
2. **Scope & methodology** — what was tested, what wasn't, standard followed (OWASP WSTG), dates, limitations.
3. **Findings** — one per issue (template above), ordered by severity.
4. **Remediation roadmap** — prioritised fixes (quick wins vs strategic).
5. **Appendices** — tools, raw evidence, out-of-scope observations.

### 5. Proof, safely
- Prove impact with the **least intrusive** PoC: a benign marker (`alert(document.domain)`), reading one non-sensitive record, a Collaborator callback — not mass extraction.
- **Don't loot.** One record proves IDOR; you don't need 10,000.
- Capture evidence as you go (request/response, timestamps). Redact secrets in the report.
- In an authorised test you **clean up and document** test artefacts (accounts created, files uploaded) — you never hide what you did.

### 6. Retest
A fix isn't a fix until confirmed. Re-run the exact reproduction steps after the change ships; mark each finding Open / Fixed / Partially fixed; watch for the fix breaking elsewhere or being bypassable.

### Revision box
- **No signed scope → no test.** RoE covers targets, allowed actions, windows, data handling, escalation, retest.
- Every finding: **CVSS vector (not just a number)** + reproducible benign PoC + stack-specific fix + retest status.
- Report = exec summary → scope/method → findings → roadmap → appendices.
- Prove with the least intrusive PoC; don't loot; clean up and document.

### Related topics
[WEB-MTH-01 · WSTG method](#web-mth-01) · [WEB-MTH-02 · Host-to-root phases](#web-mth-02) · [Part 8 · SOP checklist](#web-part-8)

### Sources
OWASP WSTG v4.2 (reporting) · FIRST CVSS 3.1 specification (vectors/bands) · PTES (reporting & RoE) · Offensive-Security-Playbook-OneNote-Notes.md (CVSS, reporting) — templates generalised for authorised testing.
