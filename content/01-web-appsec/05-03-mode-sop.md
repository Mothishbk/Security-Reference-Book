<!-- status: done -->
# SOP / Engagement Mode {#web-mode-sop}

**Use this on a real (authorised) assessment.** Goal: be systematic and miss nothing. SOP Mode drives from the methodology and the master checklist, then dips into each topic's steps as needed.

## SOP — the engagement workflow {#web-mode-sop-flow}
Follow the book's methodology — the quick loop in [WEB-MTH-01](#web-mth-01) and the full phased field book in [WEB-MTH-02](#web-mth-02):
**Permission → Recon → Map → Scan → Test → Prove → Report → Retest** (web-app → root: the 7 phases in [WEB-MTH-02](#web-mth-02)).

- Drive coverage from the [Part 8 · SOP checklist](#web-part-8) — tick it as you go.
- **Order within *Test*** (end-to-end): Recon → Authentication → Authorisation → Injection → Client-side → HTTP/request layer → Server-side (SSRF/upload/race) → Business logic → Information exposure → Validate.
- For **each finding**, jump to that topic's **Exploitation SOP** (exact steps to prove it) and **Prevention** (the remediation you'll write up).
- Need worked, end-to-end examples? [TryHackMe Machines](#web-thm) — every box carries a *Methodology mapping* table against these same phases.

## SOP — report structure {#web-mode-sop-report}
Write each finding the same way so nothing is missed:

- **Title** — the vulnerability, plainly.
- **Severity** — CVSS, with vector.
- **Affected** — URL / parameter / endpoint.
- **Steps to reproduce** — numbered, from the topic's Exploitation SOP.
- **Evidence** — request/response, screenshots.
- **Impact** — what it means for the business (from the page's *Impact*).
- **Remediation** — from the page's *Prevention*.
- **References** — CWE / OWASP / the page ID.

**Retest** after the fix (the final methodology phase) and record the result.
