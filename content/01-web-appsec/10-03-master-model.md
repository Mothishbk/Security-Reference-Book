<!-- status: done -->
## WEB-FND-03 · The master model: request loop & Source → Sink → Sanitizer {#web-fnd-03}


> **Level** Beginner · **Prereqs** [Core concepts](#web-fnd-01) · **Goal** trace any bug as Source → Sink → Sanitizer on the request loop.

### At a glance
**Definition:** two models that explain every vulnerability. (1) The **request–response loop**: every attack abuses what you **send** or what comes **back**. (2) **Source → Sink → Sanitizer**: untrusted input (source) reaching a dangerous operation (sink) without a sanitizer *for that sink* is a vulnerability.
**Think of it like:** a dumb waiter that puts the customer's order (data) and the chef's instruction on **one paper**, so the chef does both.
**Maps to:** the shared paper = input concatenated into a command · separate papers = parameterisation / encoding.

### Key ideas

**The request–response loop**

```text
   GUEST (browser)                      WEB APP                     BACK OFFICE
        |  ---- request (what you SEND) ---->  |                            |
        |                                      |  ---- query / fetch ---->  |  (DB / internal service)
        |                                      |  <---- data ------------   |
        |  <---- response (what comes BACK) -  |                            |
```

- **SQL injection** poisons what the app sends *to its database*.
- **XSS** poisons what comes *back to another user's browser*.
- **SSRF** tricks the app into *sending a request* somewhere it shouldn't.

Same loop, different arrow. When stuck on any bug, ask: *is this about what's sent, or what comes back?*

**Source → Sink → Sanitizer**

```text
SOURCE ───────► [ SANITIZER? ] ───────► SINK
(user input)     present → SAFE          (DB / page / shell / file path / parser)
                 missing → VULNERABILITY
```

| Term | Meaning | Examples |
|---|---|---|
| **Source** | attacker-controlled input | URL params, form fields, headers, cookies, uploads |
| **Sink** | dangerous operation | SQL query, OS command, `eval`, file path, HTML output, parser |
| **Sanitizer** | makes input safe *for that sink* | parameterised query, output encoding, allow-list validation |

**The five vulnerability families (one sentence for all):** *never let untrusted input become code, a command, a query, a path or an object, and never switch protection off.*

| Family | Patterns (CWE) | Fix idea |
|---|---|---|
| **A · Injection** | SQLi (89) · command (78) · eval/exec (95) · XSS (79) | keep data and instructions on separate papers: parameterise, encode, argument lists |
| **B · Deserialization** | `pickle` / `yaml.load` (502) | data-only formats: `json.loads`, `yaml.safe_load` |
| **C · Filesystem** | path traversal (22) · insecure temp file (377) | keep the path inside the base folder · create files atomically |
| **D · Weak protection** | `verify=False` (295) · MD5 / SHA-1 (327/328) | keep verification on · slow salted hashes for passwords |
| **E · Secrets** | hard-coded key / password (798) | env vars / secrets manager · rotate if leaked |

### Where to look
Every **source** listed above, and every **sink** the source can reach. This is the first question of every code review and every black-box test.

### How to find it
**White-box:** find the sink, then trace input back to a source, then look for a sanitizer *matching that sink*.
**Black-box:** send a unique marker or special character into each source, then watch where it lands (response, error, timing, callback).

### Vulnerable vs secure code
See the family pages: [SQLi](#web-inj-01), [Command injection](#web-inj-06), [XSS](#web-cli-01), [Deserialization](#web-srv-04), [Path traversal](#web-srv-01).

### Prevention
Pick the sanitizer that matches the sink: parameterise (SQL), encode for the output context (HTML), argument list with no shell (OS command), data-only parser (deserialization), canonicalise + base-dir check (file path).

### Tools, commands & labs
SAST tools automate this model with **taint analysis** (tracking input from source to sink). See [Part 8 · Which tool catches what](#web-sop-02).

### Interview Q&A
**Q: Explain source, sink and sanitizer with an example.**
"The source is attacker input, the sink is a dangerous operation, and the sanitizer makes the input safe for that specific sink. Example: `request.args["id"]` is the source, `cursor.execute()` is the sink, and a parameterised query is the sanitizer, so it's safe. Remove the parameterisation and it's SQL injection."

### Revision box
- Every attack abuses **what you SEND** or **what comes BACK**.
- **Source → Sink → Sanitizer**: no sanitizer *for that sink* = vulnerability.
- Sanitizers are **sink-specific**: HTML-encoding does nothing for SQL.
- **Trust boundaries move**: data from your own DB is still a source if a user put it there (stored XSS, second-order SQLi).

☐ Where is the source? ☐ What is the sink? ☐ Is the sanitizer the right one for that sink?

### Common mistakes & conflicts
- "I validated the input" is incomplete until you say **for which sink**.
- **Not the CIA triad.** CIA = security goals; Source/Sink/Sanitizer = how a vulnerability works.

### Related topics
[WEB-FND-01 · Core concepts](#web-fnd-01) · [WEB-INJ-01 · SQL injection](#web-inj-01) · [WEB-CLI-01 · XSS](#web-cli-01)

### Sources
Web_Security_SUPER_Study_Note.md (A1, A4) · AppSec_SUPER_Study_Note.md (§3, §5) · XSS_and_Deserialization_Explained.md · Web_Security_Cheat_Sheet.md (Foundations) · Web_Security_PlainEnglish_Playbook (PDF)
