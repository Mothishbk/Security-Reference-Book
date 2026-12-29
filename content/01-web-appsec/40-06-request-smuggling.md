<!-- status: done -->
## WEB-SRV-06 · HTTP Request Smuggling {#web-srv-06}


> **Level** Advanced · **Prereqs** [HTTP](#web-fnd-04) · **Goal** desync front/back ends to smuggle a request.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/request-smuggling)  
> **🔧 Payload bank** [HTTP Request Smuggling](#web-hunt-39)

> ⚠ **Lab / authorised use only — can modify data, run code, or disrupt service.** Use non-destructive proofs; never run in production.

### At a glance
**Definition:** a front-end server (proxy/CDN/load balancer) and a back-end server disagree about where one HTTP request ends and the next begins, so the attacker hides a second request inside the first; that smuggled request is applied to another user's connection.
**Think of it like:** the front door and the kitchen count the queue differently, so your hidden second order gets stapled onto the next guest's request.
**Maps to:** the two staff = front-end and back-end · miscounting = disagreement on `Content-Length` vs `Transfer-Encoding`.
**Placement:** OWASP **2025 A02 Misconfiguration / design** · **CWE-444**. Discovered 2005; revived by James Kettle (2019).

### How it works
**Variants:** **CL.TE** (front-end uses `Content-Length`, back-end uses `Transfer-Encoding`); **TE.CL** (the reverse); **TE.TE** (both use TE but one is tricked by an obfuscated header like `Transfer-Encoding: xchunked`); **HTTP/2 variants** (H2.CL, H2.TE, CRLF-based request splitting on downgrade to HTTP/1).

**CL.TE** — front-end honours `Content-Length` (sees one request), back-end honours `Transfer-Encoding: chunked` (stops at the `0`), leaving `GPOST...` prepended to the next user's request:
```
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```
**TE.CL** — reverse: front-end uses chunked, back-end uses `Content-Length`; the chunk-size line and a trailing `0` hide the smuggled body. The obfuscated-header `Transfer-Encoding` (space before the colon, tab, duplicate, casing) makes one server ignore TE — that's **TE.TE**.

### Impact
Bypass front-end security controls, poison the cache, capture other users' requests, reveal front-end rewriting, or deliver reflected XSS as if stored — affecting many users at once.

### Where to look
Any architecture with a front-end proxy/CDN in front of a back-end, especially where they differ in software.

### How to find it
1. **Timing probe (safest first step):** a TE.CL-style request that makes one server wait for a body that never arrives causes a measurable delay. Burp's **HTTP Request Smuggler** automates timing + differential probes.
2. **Differential confirm:** send a request that smuggles a prefix making a follow-up request return an unexpected response (e.g. a 404 on a valid path). Confirm CL.TE vs TE.CL before any impactful step.
3. Always confirm on your **own** follow-up request, not another user's, to avoid affecting real traffic.

### Exploitation SOP
Once the variant is confirmed, the smuggled prefix is applied to the *next* connection's request. Common escalations:
- **Bypass front-end controls** — smuggle a request to an admin path the front-end would block.
- **Capture another user's request** — smuggle a prefix that stores their request (headers, cookies) where you can read it.
- **Response-queue poisoning / request hijacking** — desync the response queue so users receive each other's responses.
- **Reflected → stored** — turn a reflected XSS into one delivered to other users.
- **Chain with cache poisoning** ([SRV-07](#web-srv-07)) for site-wide impact.
- **Client-side desync (CSD) [PayloadsAllTheThings].** A newer variant needing no shared back-end socket: the victim's own browser is made to send a desyncing request (an endpoint that ignores `Content-Length` on a POST), so the smuggled prefix poisons *that user's* next request. Delivered from an attacker page via `fetch(... {mode:'no-cors'})`, it reaches users behind otherwise-safe infrastructure and can harvest credentials or pivot to stored XSS. Confirm with Burp's HTTP Request Smuggler "client-side desync" probe.

### Vulnerable vs secure code
```text
❌ front-end and back-end parse length differently (CL vs TE)
✅ reject any request carrying both Content-Length and Transfer-Encoding; HTTP/2 end-to-end; matched front/back software
```

### Prevention
- Use **HTTP/2 end-to-end**; don't downgrade to HTTP/1 where possible.
- Make the front-end normalise ambiguous requests and **reject any request with both CL and TE**.
- Ideally use the **same server software** front and back so they parse identically.

### Tools, commands & labs
Burp Request Smuggler; PortSwigger request-smuggling labs; "HTTP Desync Attacks" (James Kettle).

### Interview Q&A
**Q: What causes request smuggling and how do you stop it?** "The front-end and back-end disagree on where a request ends — one honours `Content-Length`, the other `Transfer-Encoding` — so a hidden request merges into the next user's traffic. I confirm it with crafted CL+TE requests and a timing or differential response. The fix is HTTP/2 end-to-end, rejecting ambiguous requests that carry both headers, and matching the front/back server software."

### Revision box
- Request smuggling = front/back disagree on request length (CWE-444).
- Variants: **CL.TE · TE.CL · TE.TE** (+ H2.CL/H2.TE).
- Confirm via timing / differential response.
- Fix: **HTTP/2 end-to-end; reject CL+TE; matched servers**.

☐ Both CL+TE accepted? ☐ Delayed/merged response? ☐ Impact shown? ☐ HTTP/2 end-to-end?

### Common mistakes & conflicts
- Testing only in-band without the timing/differential confirmation.
- Assuming a WAF front-end is immune — the disagreement is the bug.

### Related topics
[WEB-SRV-07 · Cache Poisoning](#web-srv-07) (combined impact) · [WEB-SRV-05 · Host Header](#web-srv-05) · [WEB-CLI-01 · XSS](#web-cli-01)

### Sources
Web_Security_Complete_Reference.docx (ch.20) · Web_Security_SUPER_Study_Note.md (§18) · AppSec_SUPER_Study_Note.md (§18 #18) · Offensive-Security-Playbook-OneNote-Notes.md (§7.1) · [PayloadsAllTheThings] *Request Smuggling* (HTTP/2 downgrade, client-side desync)
