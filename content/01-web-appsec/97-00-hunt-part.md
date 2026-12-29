<!-- status: done -->
# Hunting Library · OWASP-Hunting {#web-hunt}

A complete, verbatim import of the **OWASP-Hunting** reference (v1.0.2, MIT) — 65 vulnerability categories, each with its description, attack vectors, testing approach and **every payload file**, tagged `[OWASP-Hunting]` and cross-linked to the matching SRB topic. Payloads are reproduced exactly for lab use and are never modified. A plain-English intro (`[SRB]`) is added to each. Use it as a payload bank alongside the taught topics.

> **Authorised use only.** Everything here is for labs and engagements you are permitted to test. Source: <https://github.com/OWASP/OWASP-Hunting>.

## Library index {#web-hunt-index}

**Injection**  
[SQL Injection](#web-hunt-01) → [WEB-INJ-01](#web-inj-01) · [NoSQL Injection](#web-hunt-02) → [WEB-INJ-02](#web-inj-02) · [Cross-Site Scripting (XSS)](#web-hunt-03) → [WEB-CLI-01](#web-cli-01) · [Command Injection](#web-hunt-04) → [WEB-INJ-05](#web-inj-05) · [Server-Side Template Injection (SSTI)](#web-hunt-05) → [WEB-INJ-06](#web-inj-06) · [Server-Side JavaScript Injection (SSJI)](#web-hunt-06) · [CSV Injection (Formula Injection)](#web-hunt-07) · [LDAP Injection](#web-hunt-08) → [WEB-INJ-03](#web-inj-03) · [Log Injection](#web-hunt-09) · [XML Injection](#web-hunt-10) → [WEB-INJ-07](#web-inj-07) · [Prompt Injection](#web-hunt-11) → [WEB-LOG-08](#web-log-08) · [Prototype Pollution](#web-hunt-12) → [WEB-CLI-06](#web-cli-06) · [CSS Injection](#web-hunt-13) · [XML External Entity (XXE) Injection](#web-hunt-14) → [WEB-INJ-07](#web-inj-07) · [CRLF Injection and HTTP Header Injection](#web-hunt-15) · [XPath and XSLT Injection](#web-hunt-16) · [Server-Side Includes (SSI) and Edge Side Includes (ESI) Injection](#web-hunt-17) · [Expression Language Injection (OGNL, SpEL, EL, MVEL)](#web-hunt-18) → [WEB-INJ-06](#web-inj-06) · [Email (SMTP, IMAP and MIME) Injection](#web-hunt-19)

**Access control**  
[Path Traversal](#web-hunt-20) → [WEB-SRV-01](#web-srv-01) · [IDOR (Insecure Direct Object References)](#web-hunt-21) → [WEB-IAM-03](#web-iam-03) · [Open Redirect](#web-hunt-22) → [WEB-CLI-07](#web-cli-07) · [API Authorization](#web-hunt-23) → [WEB-IAM-03](#web-iam-03)

**Auth**  
[Authentication Bypass](#web-hunt-24) → [WEB-IAM-01](#web-iam-01) · [Password Reset Vulnerabilities](#web-hunt-25) → [WEB-IAM-01](#web-iam-01) · [Weak Passwords](#web-hunt-26) → [WEB-IAM-01](#web-iam-01) · [OAuth and OpenID Connect (OIDC)](#web-hunt-27) → [WEB-IAM-02](#web-iam-02) · [SAML Vulnerabilities](#web-hunt-28) · [Session Management](#web-hunt-29) → [WEB-IAM-01](#web-iam-01) · [Multi-Factor Authentication (2FA/MFA) Bypass](#web-hunt-30) → [WEB-IAM-01](#web-iam-01) · [Rate-Limit, Brute-Force and CAPTCHA Bypass](#web-hunt-31) → [WEB-LOG-01](#web-log-01)

**Server-side**  
[Server-Side Request Forgery (SSRF)](#web-hunt-32) → [WEB-SRV-02](#web-srv-02) · [Deserialization](#web-hunt-33) → [WEB-SRV-04](#web-srv-04) · [File Upload Vulnerabilities](#web-hunt-34) → [WEB-SRV-03](#web-srv-03) · [Symbolic Link Attacks (Symlink Attacks)](#web-hunt-35) · [Timing Attacks](#web-hunt-36)

**Config & design**  
[Security Misconfiguration](#web-hunt-37) · [CORS Misconfiguration](#web-hunt-38) → [WEB-CLI-04](#web-cli-04) · [HTTP Request Smuggling](#web-hunt-39) → [WEB-SRV-06](#web-srv-06) · [JWT (JSON Web Token) Vulnerabilities](#web-hunt-40) → [WEB-IAM-04](#web-iam-04) · [Business Logic Vulnerabilities](#web-hunt-41) → [WEB-LOG-01](#web-log-01) · [Weak Cryptography](#web-hunt-42) · [Vulnerable Components](#web-hunt-43) · [Web Cache Poisoning](#web-hunt-44) → [WEB-SRV-07](#web-srv-07) · [HTTP Parameter Pollution (HPP)](#web-hunt-45) · [Host Header Attacks](#web-hunt-46) → [WEB-SRV-05](#web-srv-05) · [Subdomain Takeover](#web-hunt-47) · [Information Disclosure](#web-hunt-48) → [WEB-SRV-08](#web-srv-08) · [Type Juggling and Type Confusion](#web-hunt-49) · [Regular Expression Denial of Service (ReDoS)](#web-hunt-50) · [Supply Chain and CI/CD Security](#web-hunt-51) · [Cloud and Container Security](#web-hunt-52) · [Race Conditions](#web-hunt-53) → [WEB-LOG-02](#web-log-02) · [WAF and Filter Bypass](#web-hunt-54) · [Secrets and API-Key Exposure](#web-hunt-55) → [WEB-SRV-08](#web-srv-08) · [Discovery Wordlists: Parameters, Paths and Headers](#web-hunt-56) → [WEB-MTH-01](#web-mth-01)

**Browser & protocol**  
[Cross-Site Request Forgery (CSRF)](#web-hunt-57) → [WEB-CLI-02](#web-cli-02) · [GraphQL Security](#web-hunt-58) → [WEB-IAM-05](#web-iam-05) · [WebSocket Security](#web-hunt-59) → [WEB-CLI-05](#web-cli-05) · [Cross-Site Leaks (XS-Leaks)](#web-hunt-60) · [DOM-Based and Client-Side Attacks](#web-hunt-61) → [WEB-CLI-07](#web-cli-07) · [Clickjacking (UI Redressing)](#web-hunt-62) → [WEB-CLI-03](#web-cli-03) · [SOAP, WSDL and gRPC Security](#web-hunt-63) · [Mobile Deep Links, App Links and WebView Bridges](#web-hunt-64)

**Network**  
[Tor-Based Attacks and Anonymity Testing](#web-hunt-65)

