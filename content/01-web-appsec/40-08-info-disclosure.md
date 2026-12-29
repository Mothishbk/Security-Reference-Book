<!-- status: done -->
## WEB-SRV-08 · Information Disclosure {#web-srv-08}


> **Level** Beginner · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** find leaked errors/versions/.git/secrets.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/information-disclosure)  
> **🔧 Payload bank** [Information Disclosure](#web-hunt-48) · [Secrets and API-Key Exposure](#web-hunt-55)

### At a glance
**Definition:** a website unintentionally reveals sensitive information to its users — through verbose errors, version banners, exposed files, or weakly protected data.
**Think of it like:** staff leaving the master key list, floor plan and supplier invoices on the open front desk — no break-in needed.
**Maps to:** the key list on the desk = leaked internals (stack traces, version headers, `.git`/`.env`) that make the real attack easy.
**Placement:** OWASP **2025 A02 Misconfiguration / A04 Crypto** (2021 A05/A02) · **CWE-200**

### How it works
Common examples: **stack traces** (class names, line numbers, framework versions); **verbose headers** (`Server: Microsoft-IIS/10.0`, `X-Aspnet-Version`, `X-Powered-By` → deduce the stack); **unencrypted channel** (credentials sniffable over HTTP); **cleartext credential storage**; **unsalted one-way hashes** (reversible with rainbow tables); hard-coded secrets; `.git`/`.bak`/`.env` left in the web root; secrets in client-side JS; directory listings.

### Impact
Usually confidentiality (view sensitive data); rarely integrity/availability. Mostly it hands the attacker exactly what makes the *next* attack easy.

### Where to look
Error pages, response headers, `/.git/`, `/.env`, `/backup.bak`, `/server-status`, served JavaScript.

### How to find it
**Black-box:** recognise sensitive data; map and fuzz; brute-force/enumerate directories (ffuf, gobuster); force errors (bad types, huge input) and read the trace; grep served JS for keys; check headers for versions. **White-box:** review config for debug/diagnostic features enabled in production; audit code; review third-party integrations' config.

### Exploitation SOP
| Probe | Finding |
|---|---|
| `/.git/config`, `/.env`, `/backup.bak` | download source / secrets |
| force an error (bad type, huge input) | stack trace leaks internals |
| read response headers | backend versions → pick a known exploit |
| grep served JS | API keys / secrets in client code |

**Recon commands [HackTricks].**
```bash
# exposed .git → recover full source
git-dumper http://TARGET/.git/ ./loot          # or: wget -r http://TARGET/.git/
# sweep for common leaked files
for f in .env .git/config .DS_Store .svn/entries backup.zip backup.bak config.php.bak; do \
  curl -s -o /dev/null -w "%{http_code}  $f\n" "http://TARGET/$f"; done
# fingerprint the stack from headers
curl -sI http://TARGET | grep -iE 'server|x-powered-by|x-aspnet|x-generator'
# endpoint / backup discovery
ffuf -w wordlist.txt -u http://TARGET/FUZZ -mc 200,301,302,403
gobuster dir -u http://TARGET -w wordlist.txt -x php,bak,zip,old,txt
# secrets in downloaded JS / responses
grep -rniE 'api[_-]?key|secret|token|authorization|aws_access' ./loot/
```

### Vulnerable vs secure code
```text
❌ debug on in prod; verbose stack traces; .git/.env in web root; version headers
✅ generic error page (detail logged server-side); debug off; strip version headers; sensitive files out of web root
```

### Prevention
Generic error pages (log detail server-side); debug off in production; strip version headers; keep sensitive files out of the web root; no secrets in client code; disable unneeded third-party features; audit for disclosure in QA/build.

### Tools, commands & labs
ffuf, gobuster (directory brute force); WAVS. Information Disclosure slide deck; PortSwigger information-disclosure labs.

### Interview Q&A
**Q: How do you find and fix information disclosure?** "I request `/.git/`, `/.env` and backups, force errors to read stack traces, check headers for backend versions, and grep served JavaScript for keys. The fix is generic errors with detail logged server-side, debug off in production, stripped version headers, sensitive files out of the web root, and no secrets in client code. DAST is strong at this."

### Revision box
- Info disclosure = leaked errors / versions / `.git`/`.env` / client-side secrets (CWE-200).
- Fix: **generic errors + debug off + strip version headers + protect files/secrets**.
- DAST finds these well.

☐ Verbose errors / stack traces? ☐ Versions leaked via headers? ☐ `.git`/`.env`/backups reachable? ☐ Secrets in client JS?

### Common mistakes & conflicts
- Leaving debug on in production.
- Unsalted SHA-256 for passwords (reversible via rainbow tables) — see [WEB-FND-04](#web-fnd-04).

### Related topics
[WEB-IAM-01 · Authentication](#web-iam-01) · [WEB-FND-04 · HTTP & encoding](#web-fnd-04) · [WEB-SRV-01 · Path Traversal](#web-srv-01)

### Sources
Information Disclosure slide deck · Web_Security_Complete_Reference.docx (ch.10) · Web_Security_SUPER_Study_Note.md (§9) · WebAppSec_Masterclass_Progress.md (topic 16) · Offensive-Security-Playbook-OneNote-Notes.md (ch.10)
