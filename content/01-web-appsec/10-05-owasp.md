<!-- status: done -->
## WEB-FND-05 · OWASP Top 10: 2017 → 2021 → 2025 {#web-fnd-05}


> **Level** Beginner · **Prereqs** none · **Goal** place a vuln in the OWASP Top 10 (2017→2021→2025).

### At a glance
**Definition:** the OWASP Top 10 is a list of the ten most critical security risks to web applications, published by OWASP (a non-profit). It is built from real vulnerability data plus a community survey, and it is the awareness baseline that developers, testers and tools map findings to.
**Placement:** the **latest is OWASP Top 10:2025** (8th edition); the previous one was 2021.

### Key ideas

**Edition comparison**

| 2017 | 2021 | 2025 |
|---|---|---|
| A1 Injection | A01 Broken Access Control | A01 Broken Access Control |
| A2 Broken Authentication | A02 Cryptographic Failures | A02 Security Misconfiguration |
| A3 Sensitive Data Exposure | A03 Injection | A03 Software Supply Chain Failures *(new)* |
| A4 XML External Entities (XXE) | A04 Insecure Design | A04 Cryptographic Failures |
| A5 Broken Access Control | A05 Security Misconfiguration | A05 Injection |
| A6 Security Misconfiguration | A06 Vulnerable & Outdated Components | A06 Insecure Design |
| A7 Cross-Site Scripting (XSS) | A07 Identification & Authentication Failures | A07 Authentication Failures |
| A8 Insecure Deserialization | A08 Software & Data Integrity Failures | A08 Software or Data Integrity Failures |
| A9 Using Components with Known Vulnerabilities | A09 Security Logging & Monitoring Failures | A09 Security Logging & Alerting Failures |
| A10 Insufficient Logging & Monitoring | A10 Server-Side Request Forgery (SSRF) | A10 Mishandling of Exceptional Conditions *(new)* |

**What changed 2021 → 2025:** two new categories: *Software Supply Chain Failures* (grew out of "Vulnerable and Outdated Components") and *Mishandling of Exceptional Conditions*. **SSRF** (A10 in 2021) was merged into **Broken Access Control**. *Security Misconfiguration* rose from #5 to #2; Cryptographic Failures, Injection and Insecure Design each moved down.

**2025 list with one remediation each**
🧠 *"**A** **M**ad **S**quirrel **C**an **I**nvade **D**esigner's **A**ttic **I**n **L**ate **E**vening"* → Access · Misconfig · Supply chain · Crypto · Injection · Design · Auth · Integrity · Logging · Exceptions

| # | Category | What it is | Remediation |
|---|---|---|---|
| A01 | Broken Access Control | Logged in, but no check you're *allowed* (IDOR, admin pages); SSRF now lives here | Deny by default; authorize on the server on every request; check object ownership |
| A02 | Security Misconfiguration | Default passwords, debug on in prod, open buckets, missing headers | One repeatable hardening process; remove unused features; set security headers |
| A03 | Software Supply Chain Failures | Risk from code you didn't write (Log4Shell, SolarWinds) | SBOM; SCA; signed, trusted packages; secure CI/CD; MFA on repos |
| A04 | Cryptographic Failures | No HTTPS, weak algorithms (MD5), badly stored passwords | TLS 1.2+; encrypt at rest; bcrypt / Argon2; no deprecated algorithms |
| A05 | Injection | Input treated as a command (SQLi, XSS, command injection) | Parameterised queries; output encoding; server-side validation |
| A06 | Insecure Design | Flaw in the plan, not the code (business logic, no attempt limit by design) | Threat modeling in design; secure patterns; misuse-case tests |
| A07 | Authentication Failures | Weak passwords, no lockout, enumeration, no MFA | MFA; no default creds; rate-limit / lockout; generic errors; slow salted hashing |
| A08 | Software or Data Integrity Failures | Unsigned updates, insecure deserialization, open CI/CD | Verify signatures; don't deserialize untrusted data; secure the pipeline |
| A09 | Security Logging & Alerting Failures | Attacks go unnoticed | Log failed logins / access-denied with context; alert; IR plan |
| A10 | Mishandling of Exceptional Conditions | Stack traces, **fails open**, half-done transactions | Global error handler; **fail closed**; roll back; generic errors |

### Interview Q&A
**Q: What is the OWASP Top 10 and what's the latest version?** "A list of the ten most critical web application security risks, published by OWASP from real vulnerability data plus a community survey. The latest is **2025**, the eighth edition; the previous was 2021."

**Q: Name the Top 5 with remediations.** "Broken Access Control: deny by default and check authorization server-side on every request. Security Misconfiguration: a repeatable hardening process. Software Supply Chain Failures: an SBOM, SCA and signed packages. Cryptographic Failures: TLS everywhere, encryption at rest, bcrypt or Argon2. Injection: parameterised queries and output encoding."

### Revision box
- Latest = **2025**. A01 is still **Broken Access Control**.
- New in 2025: **A03 Supply Chain**, **A10 Exceptional Conditions**. **SSRF → inside A01.**
- Injection: A1 (2017) → A03 (2021) → **A05 (2025)**.
- Mnemonic: *A Mad Squirrel Can Invade Designer's Attic In Late Evening.*

☐ Am I quoting 2025 numbering when asked for "the latest"?

### Common mistakes & conflicts
> **⚠ Conflict: numbering across your notes.** The Complete Reference and the masterclass / AppSec notes use **2021** numbering ("Injection A03", "SSRF A10") and call 2021 "current". The Interview Answer Sheet uses **2025**. *Cause: version change, not an error.* Use 2025 when asked for the latest; the 2021 references on other pages are labelled as 2021. Logged in [Conflicts log](#web-app-02).

### Related topics
[WEB-IAM-03 · Access control](#web-iam-03) · [WEB-INJ-01 · SQL injection](#web-inj-01) · [WEB-SRV-02 · SSRF](#web-srv-02)

### Sources
WebAppSec_Interview_Answer_Sheet.md (Part 1) · WebAppSec_Interview_QA_Sheet.pdf · Web_Security_Complete_Reference.docx (OWASP table) · SQL Injection slide deck (2010–2017 lists) · CyberSecurity_Interview_Cheat_Sheet.md (§11) · WebAppSec_Interview_Question_Bank.md (§2)
