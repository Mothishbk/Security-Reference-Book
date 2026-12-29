<!-- status: done -->
# Part 10 · Rapid revision {#web-part-10}
<a id="web-rev-01"></a>

Last-minute recall. Every line points to a chapter if you need the detail.

## One-liners (fix-first)
- **Every bug** = untrusted input reaching power without being made safe, OR trusting something you shouldn't.
- **Source → Sink → Sanitizer** — no sanitizer for *that* sink = vulnerability.
- **Authentication** = who you are · **Session** = still you · **Access control** = what you may do. Most breaches are access control.
- **Same-Origin: can SEND, can't READ** → seeds CSRF, CORS bugs, clickjacking; doesn't guard WebSockets → CSWSH.
- **SQLi** fix = parameterise · **XSS** fix = output-encode + CSP · **path traversal** fix = canonicalise + base-dir check.
- **C**SRF hits the **C**lient; **S**SRF hits the **S**erver. SSRF crown jewel = `169.254.169.254` (Capital One).
- **IDOR** = change the ID, get someone else's data — authenticated, not authorized. SAST can't see it.
- **Business logic & race conditions** = valid requests used wrongly — humans only; make check-and-act atomic.
- **JWT** = verify the signature + pin the algorithm. **OAuth** = allow-list `redirect_uri` + enforce `state`.
- **XXE** = disable external entities. **SSTI** = `{{7*7}}`→49→RCE. **Deserialization** = don't deserialize untrusted data.
- **CORS** = never reflect Origin with credentials. **Host header** = build URLs from config. **Clickjacking** = `frame-ancestors`.
- **NoSQLi** = `{"$ne":""}` → validate types. **LDAP** = escape filter metacharacters; `(&)` is always true. **ORM** = avoid raw methods; patch the library.
- **Prototype pollution** = block `__proto__`. **GraphQL** = kill introspection + authz per resolver.
- **File upload** = allow-list real content, store outside web root, non-executable, random names.
- **A10 (2025) truncation** = reject over-length input, don't silently "fix" it; fail closed.
- **No single tool finds everything** — SAST reads code, DAST attacks the app, SCA checks libraries, humans catch logic.
- **The two rules:** never trust user input (check server-side) · prefer allow-list over block-list.
- **Only test what you're authorised to test.**

## All analogies in one place (Grand Hotel)
| # | Vulnerability | One-line analogy |
|---|---|---|
| 1 | SQL Injection | kitchen obeys extra instructions on the order slip |
| 2 | NoSQL Injection | "match any guest whose name isn't blank" |
| 3 | LDAP Injection | a directory clerk who matches everyone on a crafted slip |
| 4 | ORM Injection | a translator you hand a raw, untranslated instruction |
| 5 | Command Injection | "ping this — and also read out the master key list" |
| 6 | SSTI | the mail-merge welcome letter that does maths, then runs commands |
| 7 | XXE | an order slip that makes the kitchen fetch any file |
| 8 | Path Traversal | a luggage ticket that climbs into the manager's safe room |
| 9 | SSRF | the concierge fetches a document from the staff-only back office |
| 10 | File Upload | a disguised saboteur uploaded as a "photo" |
| 11 | Deserialization | flat-pack furniture whose hidden instructions run on unboxing |
| 12 | Host Header | lying on the envelope's return address to steal the reset link |
| 13 | Request Smuggling | two staff counting the queue differently |
| 14 | Cache Poison/Deception | spiking the shared water cooler / filing a private bill in the public rack |
| 15 | Information Disclosure | the master key list left out on the front desk |
| 16 | XSS | a poisoned note on the lobby board pickpockets every reader |
| 17 | CSRF | your room key auto-stamps a scammer's forged bill |
| 18 | Clickjacking | a fake lobby laid over the real reception desk |
| 19 | CORS | a receptionist who repeats back any company name and hands over the file |
| 20 | WebSockets / CSWSH | CSRF for an open phone line opened as you |
| 21 | Prototype Pollution | editing the master guest template so everyone becomes VIP |
| 22 | Authentication | a lazy doorman with no lockout who confirms who's a guest |
| 23 | OAuth | the valet delivers your car to any address on the ticket |
| 24 | Access Control / IDOR | a key card that opens every room, not just yours |
| 25 | JWT | scribbling "VIP" on a wristband nobody verifies |
| 26 | GraphQL | a buffet menu that also prints the whole kitchen layout |
| 27 | Business Logic | booking −1 nights to get a refund |
| 28 | Race Conditions | ten identical vouchers handed to ten waiters at once |
| 29 | Exceptional conditions / truncation | a 5-letter name tag that cuts "Adminxyz" to "Admin" |
| 30 | Web LLM | an intern concierge who follows any sticky note he reads |

## OWASP 2025 mnemonic
*A Mad Squirrel Can Invade Designer's Attic In Late Evening* → Access · Misconfig · Supply chain · Crypto · Injection · Design · Auth · Integrity · Logging · Exceptions.
