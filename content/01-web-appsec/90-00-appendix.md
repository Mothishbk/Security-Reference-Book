<!-- status: partial -->
# Appendices {#web-appendix}

## Source register {#web-app-01}

Every file this stream is built from. New sources are added here when a topic is added.

| Code | File | Type | Covers |
|---|---|---|---|
| S-SLIDES | 16 Rana Khalil decks (`1 .1 …Complete Guide…`) | course slides | per-topic theory, find, exploit, prevent |
| S-REF | Web_Security_Complete_Reference.docx | consolidated reference | all 28 + DOM/API, full detail |
| S-SUPER | Web_Security_SUPER_Study_Note.md | study note | 25 vulns, Grand Hotel analogies, Q&A |
| S-CHEAT | Web_Security_Cheat_Sheet.md | cheat sheet | 25 one-card vulns |
| S-APPSEC | AppSec_SUPER_Study_Note.md | study note | source/sink, tool coverage, web playbook |
| S-XSS | XSS_and_Deserialization_Explained.md | deep dive | XSS vs deserialization |
| S-HOST | Host_Header_Attack_Explained.md | deep dive | Host header, X-Forwarded-Host |
| S-CSWSH | cswsh_flow.svg | diagram | CSWSH flow |
| S-ANSWER | WebAppSec_Interview_Answer_Sheet.md | interview | 52 model answers |
| S-QBANK | WebAppSec_Interview_Question_Bank.md | interview | question drill list |
| S-QASHEET | WebAppSec_Interview_QA_Sheet.pdf | interview | 79-question export |
| S-CYBER1 | CyberSecurity_Interview_Cheat_Sheet.md | reference | web section, crypto, ports |
| S-CYBER2 | Cybersecurity_Interview_Cheat_Sheet.md | reference | web/OWASP quick hits |
| S-PBOOK | Web_Security_PlainEnglish_Playbook (PDF) | playbook | analogy-first chapters |
| S-OFF | Offensive-Security-Playbook-OneNote-Notes.md | lab playbook | 88 practical testing topics |
| S-LDAP | LDAP_-_Injection.docx | new (23 Nov) | LDAP injection lab |
| S-ORM | ORM.docx | new (24 Nov) | ORM injection lab |
| S-SSTI | SSTI.docx | new (22 Nov) | SSTI lab |
| S-ADVSQL | Adv_sql.docx | new (25 Nov) | advanced SQLi: second-order, filter/WAF evasion, OOB, header/stored-proc/XML-JSON injection, automation |
| S-NOSQL | nosql.docx | new (24–25 Nov) | NoSQL/MongoDB: operator & syntax injection, `$ne`/`$nin`/`$regex`/`$where`, password extraction, defences |
| S-HACKTRICKS | hacktricks.wiki (SQLi, NoSQL, file-inclusion, SSRF, file-upload, …) | external reference | added payloads, bypass ladders and tooling across topics, each tagged [HackTricks] in-text |
| S-PATT | PayloadsAllTheThings; OWASP *SQLi Bypassing WAF* | external reference | corroborating payload lists (SSRF, upload, WAF bypass, LLM Top 10), tagged in-text |

## Conflicts & corrections log {#web-app-02}

Where two sources disagree, or a source is wrong, both are kept and the difference is explained here. Nothing is changed silently.

| # | Topic | Source says | Book uses | Cause / note |
|---|---|---|---|---|
| C1 | OWASP numbering | Reference & masterclass: "Injection A03, SSRF A10, 2021 is current" | 2025 numbering when asked for the latest; 2021 refs labelled 2021 | version change (2021 vs 2025 editions) |
| C2 | LDAP ([INJ-03](#web-inj-03)) | auth-bypass section footer reads "From …/**orminjection**" | kept as LDAP content | copy-paste labelling error in the source |
| C3 | SSTI ([INJ-06](#web-inj-06)) | probe written `#{7*7)`; Jinja2 sandbox passed as an *extension*; garbled reverse-shell lines; one block footed "…/**ldapinjection**" | corrected probe `#{7*7}`, `SandboxedEnvironment` instantiated, clean placeholder shell, kept as SSTI | source typos / mislabels |
| C4 | ORM ([INJ-04](#web-inj-04)) | vulnerable class shown as both `Admins::` and `User::`; `where()` said to "escape" input | treated as one example; clarified `where()` **binds parameters** (PDO) | inconsistent example naming; imprecise wording |
| C5 | NoSQL ([INJ-02](#web-inj-02)) | Adv_sql.docx gives a JSON `username: admin' OR '1'='1--` reaching a **SQL** query, under a NoSQL-adjacent heading | kept under SQLi (JSON→SQL), not MongoDB NoSQL | the example is SQL injection via a JSON parser, not operator/syntax NoSQL injection |

## Change log {#web-app-03}

| Date | Page | What changed | Source |
|---|---|---|---|
| 2026-11-24 | Stream 01 created | 35 topics across 10 parts + front matter, appendices, build tooling | consolidation of all web-security material; +LDAP, ORM, SSTI (new) |
| 2026-11-25 | [INJ-01 SQLi](#web-inj-01) | expanded with advanced techniques: second-order, filter/WAF evasion, out-of-band (MySQL/MSSQL/Oracle), HTTP-header/stored-proc/XML-JSON injection, automation tools | Adv_sql.docx + [HackTricks]/OWASP WAF-bypass |
| 2026-11-25 | [INJ-02 NoSQL](#web-inj-02) | rewritten: MongoDB model, operator vs syntax injection, array-passing, `$ne`/`$nin`/`$regex`/`$where`, password extraction, defences | nosql.docx + [HackTricks] |
| 2026-11-25 | **All topic pages deep-dived** | expanded mechanics, exploitation payloads/bypass ladders and tooling across every topic — e.g. path traversal→LFI/RFI + wrappers, SSRF per-cloud metadata + bypass ladder, file-upload extension/magic-byte/polyglot ladder, deserialization magic-methods + ysoserial/phpggc, request-smuggling CL.TE/TE.CL shapes, XSS filter/CSP evasion + DOM sinks, CSRF token-bypass ladder, auth MFA/reset/spray, GraphQL introspection/batching, command-injection filter bypass, Web LLM OWASP-LLM-Top-10 | [HackTricks] · PayloadsAllTheThings · OWASP (WAF-bypass, LLM Top 10) — all added items tagged in-text |

## Parking lot — out-of-stream material {#web-app-04}

Material in your files that is **not** web-application-vulnerability content, parked for its own future stream so nothing is lost:

- **Network pentest / VAPT** (→ Stream 02): nmap, ports, OSI, ARP/DNS, Active Directory (Kerberoasting, pass-the-hash), Metasploit, privilege escalation, malware analysis, SOC/SIEM, MITRE ATT&CK — from the two Cybersecurity cheat sheets.
- **AppSec tooling & DevSecOps** (→ Stream 03): SAST/SCA/DAST tooling depth, SonarQube, CI/CD pipeline security, containers, secrets management, threat modeling/STRIDE, vulnerability management — from AppSec_SUPER_Study_Note and the interview answer sheet Parts 2–6.

These are summarised where a web topic needs them (e.g. "which tool catches what"), but their full treatment belongs to those streams.
