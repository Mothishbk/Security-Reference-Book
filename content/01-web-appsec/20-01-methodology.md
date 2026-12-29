<!-- status: done -->
## WEB-MTH-01 · Web app testing method (OWASP WSTG) {#web-mth-01}


> **Level** Intermediate · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** run the WSTG method end-to-end on a target URL.  
> **🔧 Payload bank** [Discovery Wordlists: Parameters, Paths and Headers](#web-hunt-56)

### At a glance
**What this page is:** the one method that sits under every topic in this book. We test web apps the **OWASP WSTG** way — walk the app, find every input, probe it, read the response, prove the impact.
**Think of it like:** a building inspection. You do the same checks at every door and window, in the same order, every time.
**Adopted standard:** **OWASP WSTG v4.2** (Web Security Testing Guide). It also lines up with PTES, NIST SP 800-115 and OSSTMM, so a report can cite any of them.

### The standard we follow: OWASP WSTG
WSTG is OWASP's checklist for testing a web app. It splits the whole attack surface into **12 test areas**, each with a code (e.g. `WSTG-ATHN` for authentication). We use those 12 areas as our map: every topic in this book belongs to one of them. Work top to bottom and you have covered the app.

| WSTG area | Code | What you check | Where in this book |
|---|---|---|---|
| Information Gathering | `WSTG-INFO` | Fingerprint the stack, find endpoints, read client JS | [Part 2 · Methodology & Recon](#web-part-2) |
| Configuration & Deployment | `WSTG-CONF` | Server config, HTTP methods, headers, exposed files | [Part 4 · Server-side](#web-part-4) |
| Identity Management | `WSTG-IDNT` | Registration, roles, account provisioning | [Part 6 · Identity, Access & APIs](#web-part-6) |
| Authentication | `WSTG-ATHN` | Login, password reset, lockout, MFA | [Part 6 · Identity, Access & APIs](#web-part-6) |
| Authorization | `WSTG-ATHZ` | Access control, IDOR, privilege escalation | [Part 6 · Identity, Access & APIs](#web-part-6) |
| Session Management | `WSTG-SESS` | Cookies, tokens, logout, CSRF | [Part 6 · Identity, Access & APIs](#web-part-6) |
| Input Validation | `WSTG-INPV` | SQLi, XSS, command injection, SSTI, XXE | [Part 3 · Injection](#web-part-3) · [Part 4 · Server-side](#web-part-4) |
| Error Handling | `WSTG-ERRH` | Stack traces and error pages that leak info | [Part 1 · Foundations](#web-part-1) |
| Cryptography | `WSTG-CRYP` | Weak TLS, weak hashing, secrets in the clear | [Part 1 · Foundations](#web-part-1) |
| Business Logic | `WSTG-BUSL` | Abusing the intended flow, race conditions | [Part 7 · Logic & Emerging](#web-part-7) |
| Client-side | `WSTG-CLNT` | XSS, CORS, clickjacking, postMessage, DOM | [Part 5 · Client-side & Browser](#web-part-5) |
| API Testing | `WSTG-APIT` | REST/GraphQL endpoints, mass assignment | [Part 6 · Identity, Access & APIs](#web-part-6) |

### How to run an engagement (the 8 steps)
This is the WSTG method in running order — the answer to *"how do you pentest a URL?"*. **Each step exists because the one before it set it up** — read the *why* and the order stops feeling random:

**Permission → Recon → Map → Scan → Test → Prove → Report → Retest.**

1. **Permission** — *why first:* you are not allowed to touch anything until this exists. Get written sign-off and an agreed scope. This decides what is in bounds for every step after it; everything later is illegal without it.
2. **Recon** — *why now:* you can't test what you haven't found. Now that you're allowed in, learn what the target is — fingerprint the stack (headers, Wappalyzer), read `robots.txt`, find subdomains and hidden folders. Output: which technologies and entry points exist. *(`WSTG-INFO`)*
3. **Map** — *why now:* recon finds hosts; mapping turns them into a concrete to-do list. Browse the whole app through the Burp proxy and list every endpoint, input and user role. Output: the exact surface to test.
4. **Scan** — *why now:* clear the easy wins before spending hours by hand. Run ZAP / Burp scanner / Nuclei over the mapped surface. The tools catch the obvious bugs fast, so your manual time goes on what they miss.
5. **Test** — *why now:* the surface is mapped and the noise is cleared, so the real work can start. Test each WSTG area by hand — auth, access control (use **two accounts** for IDOR), injection, business logic. Tools: Repeater, Intruder, Collaborator.
6. **Prove** — *why now:* a bug nobody can reproduce gets ignored. Turn each suspected flaw into safe, evidenced proof of real impact. Don't loot — a benign marker is enough. This is what makes the report credible.
7. **Report** — *why now:* findings are useless to the client until they're written down and fixable. Each one: CVSS severity, impact, steps to reproduce, and the fix.
8. **Retest** — *why last:* a fix isn't a fix until it's confirmed. After the client ships the change, check it actually closes the hole.

> **Endpoint** = one URL + one HTTP method the app accepts (`POST /login`, `GET /api/orders/1001`). All the endpoints together are the attack surface.
> **In an authorised test you do NOT cover your tracks.** You clean up test artefacts and document them — you never hide what you did. (That is the difference from the CEH attacker model, which ends in "covering tracks".)

### The per-input loop (used in every topic)
Inside step 5, almost every single bug is found with the same five moves. **Each move answers a question the move before it raised:**

1. **Map** — *where could input even go?* Walk the feature; note where input enters and where output or a side-effect comes out.
2. **Find inputs** — *which of those can I actually control?* Query params, body, URL path, headers, cookies, file names — anything the client controls.
3. **Probe** — *does this input do anything unusual?* Send a special character or a unique marker and watch.
4. **Read the response** — *what did the probe reveal?* Errors, reflected text, timing changes, different behaviour, out-of-band callbacks.
5. **Confirm** — *is it really exploitable?* Build a small proof that shows real impact.

Black-box tests the running app. White-box adds source review. Using both finds the most.

### Reconnaissance toolkit (`WSTG-INFO`)
| Area | Tools / sources |
|---|---|
| Subdomains | crt.sh, VirusTotal, Netcraft, chaos, c99, SubScan |
| Directories / endpoints | ffuf, gobuster, dirsearch |
| Admin panels | forced browsing, wordlists |
| Parameters / URLs | param extraction, waybackurls |
| Tech fingerprint | cookies, headers, Wappalyzer, source signatures |
| Origin IP (behind Cloudflare) | historical DNS, SSL cert pivoting |
| DNS zone transfer | `dig axfr @ns target.com` |
| API docs | Swagger / OpenAPI discovery |
| Google dorking | `site:` `intitle:"index of"` `inurl:admin` `filetype:` |

Order of approach: **passive (OSINT) → semi-passive → active.**

**Suggested testing order (so nothing is missed):** Recon → Authentication → Authorization → Injection → Client-side → HTTP/request layer → Server-side (SSRF / upload / race) → Business logic → Information exposure → Cloud / infrastructure → Validate → Report.

### Score and report it (CVSS)
| Band | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 0.1–3.9 |
| None | 0.0 |

CVSS base metrics: Attack Vector, Complexity, Privileges Required, User Interaction, Scope, and CIA impact. A **9.8** means: over the network, easy, no privileges, no user action, full CIA impact (e.g. unauthenticated RCE). **Check the CPE** for the exact affected versions.

A good finding reads: Title → Severity/CVSS → Asset → Description → Evidence/PoC → Business impact → Fix → References. Track it to closed on retest.

### Worked examples (this method on real targets)
[WEB-THM-01 · Hammer](#web-thm-01) and [WEB-THM-02 · Injectic](#web-thm-02) in the [TryHackMe Machines](#web-thm) section each carry a step-by-step *Methodology mapping* table showing how these steps play out live. For taking a whole box to root, see the phase model in [WEB-MTH-02](#web-mth-02).

### Interview Q&A
**Q: How do you pentest a web app / URL?** "I follow the OWASP WSTG. Permission first — written sign-off and scope. Then recon to fingerprint the stack; map the whole app through the Burp proxy, listing every endpoint and role; a quick automated scan for easy wins; then manual testing, one WSTG area at a time — auth, access control with two accounts for IDOR, injection, business logic — using Repeater, Intruder and Collaborator. I prove impact safely, report each finding with CVSS, steps and a fix, and retest after the fix ships."

### Revision box
- **Adopted standard: OWASP WSTG** — 12 test areas cover the whole app.
- Engagement order: **Permission → Recon → Map → Scan → Test → Prove → Report → Retest.**
- Per-input loop: **map → inputs → probe → read → confirm.**
- Authorised tests **don't cover tracks** — clean up and document.
- CVSS: Critical 9.0+ · High 7+ · Medium 4+ · Low 0.1+. Check the **CPE** for affected versions.

☐ Written permission + scope? ☐ Endpoints and roles mapped? ☐ All 12 WSTG areas covered? ☐ Two accounts for access-control tests? ☐ Evidence + CVSS + fix per finding? ☐ Retest planned?

### Related topics
[WEB-MTH-02 · Host-to-root phases](#web-mth-02) · [WEB-FND-01 · Core concepts](#web-fnd-01) · [WEB-FND-03 · Master model](#web-fnd-03) · [Part 8 · SOP checklist](#web-part-8)

### Sources
OWASP WSTG v4.2 (adopted standard — 12 test categories, engagement flow) · Web_Security_Complete_Reference.docx (universal testing method) · Offensive-Security-Playbook-OneNote-Notes.md (recon, workflow, CVSS) · WebAppSec_Interview_Answer_Sheet.md (Part 5b) · CyberSecurity_Interview_Cheat_Sheet.md (§2, §5, §14) · Cybersecurity_Interview_Cheat_Sheet.md (§4)
