<!-- status: done -->
## WEB-SRV-07 · Web Cache Poisoning & Deception {#web-srv-07}


> **Level** Advanced · **Prereqs** [HTTP](#web-fnd-04) · **Goal** poison a cache via an unkeyed input.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/web-cache-poisoning)  
> **🔧 Payload bank** [Web Cache Poisoning](#web-hunt-44)

> ⚠ **Lab / authorised use only — can modify data, run code, or disrupt service.** Use non-destructive proofs; never run in production.

### At a glance
**Definition:** two opposite cache abuses. **Poisoning** — send a request that produces a harmful response the cache stores and serves to everyone. **Deception** — trick the cache into storing a victim's private page, then fetch that cached copy.
**Think of it like:** **poisoning** spikes the shared lobby water cooler (everyone who drinks is affected); **deception** files your private bill in the public pamphlet rack.
**Maps to:** the cooler/rack = the cache · poisoning = an *unkeyed* input changes the stored response for all · deception = a private page cached under a static-looking URL.
**Placement:** OWASP **2025 A02 Misconfiguration** · Poisoning **CWE-349**, Deception **CWE-525**

### How it works
A cache decides whether to serve a stored response by generating a **cache key** from parts of the request (usually method + URL). Parts it ignores are **unkeyed**.
- **Poisoning:** if an **unkeyed input** (e.g. a header the cache ignores for the key but the app uses in the response) changes the response, you poison the stored copy without changing the key. Sites can key extra headers with `Vary`.
- **Deception:** caches often store responses that look like static files based on the URL suffix. Request a private page with a fake static suffix — `/my-account/wcd.css` — and the app may serve the account page while the cache stores it as a "`.css`" the attacker then fetches.

### Impact
- Poisoning: one request affects all users of a cached page — injected XSS, malicious redirect, or a broken page for everyone (also reachable via response splitting / request smuggling).
- Deception: steal another user's private data cached under a URL the attacker can reach.

### Where to look
Cached pages behind a CDN; check `X-Cache: hit/miss`, `CF-Cache-Status`. For deception, authenticated pages that can be requested with a fake extension.

### How to find it
**Poisoning:** add odd headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`), unkeyed cookies/params, and "fat GET" (GET with a body); check whether they change the response but not the key, and whether it's cached. First understand how the target cache works. **Deception:** append fake static paths/extensions to private pages; ensure each test request has a **different** cache key so you don't cache your own copy.

### Exploitation SOP
- **Poisoning:** find an unkeyed input that changes the response (a gadget — e.g. reflects a header into a `script src` or a redirect), then send it so the poisoned response is cached and served to others.
- **Deception:** request `/account/wcd.css`; if the private page is cached, retrieve the cached copy from the public URL.
- **Deception path-confusion ladder [PayloadsAllTheThings]** — the app and the cache disagree on where the path ends, so try each delimiter form against a sensitive page and watch for a cache *hit* on the public URL: path-append `/account.php/nonexistent.css`; encoded newline `/account.php%0Anonexistent.css`; semicolon `/account.php%3Bnonexistent.css`; fragment `/account.php%23nonexistent.css`; and question-mark `/account.php%3Fname=valnonexistent.css`. Also probe cached static *types* the CDN trusts (`.css`, `.js`, `.jpg`, `.ico`, `.svg`). On Cloudflare, the `cf-cache-status: HIT` header confirms it.

### Vulnerable vs secure code
```text
❌ a header the cache ignores for its key but the app reflects into the response
✅ key every input that affects the response (Vary), or disable caching for that page; cache only Content-Type-static responses
```

### Prevention
- Poisoning: don't let unkeyed inputs influence the response; if a header affects the response, include it in the cache key (or don't cache that page).
- Deception: cache only genuinely static responses (match on `Content-Type`, not just the URL suffix); enable CDN protections (e.g. Cloudflare Cache Deception Armor); never cache authenticated/private responses.
- Both: understand your CDN/cache keyed/unkeyed defaults.

### Tools, commands & labs
Burp Param Miner; PortSwigger web-cache-poisoning and web-cache-deception labs; "Practical Web Cache Poisoning" (James Kettle).

### Interview Q&A
**Q: Cache poisoning vs deception?** "Poisoning: an unkeyed input changes a response that the cache then serves to everyone. Deception: I trick the cache into storing a private page as if it were static, then fetch it. Fix: key every input that affects the response and cache only genuinely static, non-private content."

### Revision box
- Poisoning = unkeyed input → cached for everyone (CWE-349). Deception = private page cached under a fake static URL (CWE-525).
- Signals: `X-Cache: hit`, `CF-Cache-Status`; suffix `/…/wcd.css`.
- Fix: **key all influential inputs; cache only static, non-private content**.

☐ Unkeyed header/cookie/param changes a cached response? ☐ Private page cached via a fake suffix? ☐ Gadget (XSS/redirect) available?

### Common mistakes & conflicts
- Caching private pages by URL suffix instead of `Content-Type`.
- Forgetting to vary your own cache key while testing deception (you cache your own copy).

### Related topics
[WEB-SRV-05 · Host Header](#web-srv-05) · [WEB-SRV-06 · Request Smuggling](#web-srv-06) · [WEB-CLI-01 · XSS](#web-cli-01)

### Sources
Web_Security_Complete_Reference.docx (ch.21, 22) · Web_Security_SUPER_Study_Note.md (§19) · AppSec_SUPER_Study_Note.md (§18 #19) · Offensive-Security-Playbook-OneNote-Notes.md (§7.4) · [PayloadsAllTheThings] *Web Cache Deception* (path-confusion delimiter ladder, Cloudflare `cf-cache-status` detection)
