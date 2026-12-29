<!-- status: done -->
## WEB-SRV-05 · HTTP Host Header Attacks {#web-srv-05}


> **Level** Intermediate · **Prereqs** [HTTP](#web-fnd-04) · **Goal** abuse a trusted Host header (reset/cache/routing).  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/host-header)  
> **🔧 Payload bank** [Host Header Attacks](#web-hunt-46)

### At a glance
**Definition:** the app trusts the attacker-controllable `Host` (or `X-Forwarded-Host`) header to build links or make routing/security decisions, enabling password-reset poisoning, auth bypass and routing-based SSRF.
**Think of it like:** you mail a password-reset request from inside the **real** hotel but write **your own** address on the envelope's return line; the hotel prints the reset link from that return address and mails it to you.
**Maps to:** the envelope's return address = the `Host`/`X-Forwarded-Host` header you control · the hotel printing links from it = the app trusting the header.
**Placement:** OWASP **2025 A01 / A02** (2021 A01/A05) · **CWE-644**

### How it works
**Key misconception to kill:** the `Host` header does **not** decide where the request travels — the network destination is the IP you connect to. The `Host` header is just a label *inside* the request. In the attack you connect to the **real** server and write a fake `Host`; the real server misuses that label when it builds a link.

**Three forms (one idea — the app trusts an attacker-controlled header):**

| Case | Header set | How the app misuses it |
|---|---|---|
| 1 · Reset poisoning | `Host: evil.com` | builds the reset **link** → OUTPUT case |
| 2 · Access bypass | `Host: localhost` | treats the request as internal/trusted → DECISION case |
| 3 · Proxy side-door | `X-Forwarded-Host: evil.com` | same as case 1, via the reverse-proxy's forwarded header |

**Reset-poisoning flow:** connect to the real server with `Host: evil.com` on a reset for `victim@bank.com` → the real server generates a **genuine valid token** → builds `https://evil.com/reset?token=REAL_TOKEN` → emails it to the victim → victim clicks → token lands on the attacker → account takeover.

### Impact
Account takeover (reset poisoning), internal access (routing-based SSRF via `Host: internal-IP`), auth bypass (`Host: localhost`), and cache poisoning affecting all users.

### Where to look
Password-reset emails, any absolute URL the app builds, and routing logic — anywhere the `Host`/`X-Forwarded-Host` value could be reflected or trusted.

### How to find it
Supply an arbitrary `Host` and see if it is accepted; test flawed validation (add a port, subdomains); send ambiguous requests (duplicate `Host`, absolute request line); inject override headers (`X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`). Trigger a reset and inspect the link's domain. Because browsers set `Host` automatically, craft the raw request by hand (Burp) — it is a manual/DAST test.

### Exploitation SOP
```text
POST /reset HTTP/1.1
Host: evil.com                 → reset link points to https://evil.com/reset?token=…
X-Forwarded-Host: evil.com     → same when the app trusts the forwarded header
Host: localhost                → auth bypass (treated as internal)
Host: 192.168.0.x              → routing-based SSRF into the internal network
```

### Vulnerable vs secure code
```text
✅ build security-sensitive URLs (reset links) from server-side config, not the Host header
✅ validate Host and X-Forwarded-Host against an allow-list; ignore override headers
```

### Prevention
If possible, avoid using the `Host` header in server-side code. If you must, validate it against an allow-list; don't support host-override headers; build absolute URLs from configuration; don't co-host internal apps with public content.

### Tools, commands & labs
Burp (craft raw requests), Burp Collaborator (confirm reflection). Host Header slide deck; `Host_Header_Attack_Explained.md`; PortSwigger host-header labs.

### Interview Q&A
**Q: "If I change the Host, won't my request go to the fake site?"** "No. The destination is the IP you connect to; the `Host` header is just a label inside the request. You connect to the real server and write a fake `Host`, and the real server foolishly trusts that label when it builds a link — for example a password-reset link that then points at your domain. The fix is to build URLs from server config and validate the `Host` against an allow-list."

### Revision box
- Host header attack = app trusts the attacker-controlled `Host`/`X-Forwarded-Host` (CWE-644).
- Forms: reset poisoning (OUTPUT) · `Host: localhost` bypass (DECISION) · `X-Forwarded-Host` side-door.
- Destination is the IP, not the `Host` label.
- Fix: **config-based URLs + allow-list validation + no override headers**.

☐ Arbitrary `Host` accepted? ☐ Override headers honoured? ☐ Reset link built from `Host`? ☐ `Host: localhost` bypass? ☐ Routing-based SSRF?

### Common mistakes & conflicts
- Believing the `Host` header routes the request.
- Trusting `X-Forwarded-Host` blindly behind a proxy.

### Related topics
[WEB-SRV-02 · SSRF](#web-srv-02) (routing-based) · [WEB-SRV-07 · Cache Poisoning](#web-srv-07) · [WEB-IAM-01 · Authentication](#web-iam-01) (reset flow)

### Sources
Host Header slide deck · Host_Header_Attack_Explained.md (×2 copies — deduplicated) · Web_Security_Complete_Reference.docx (ch.12) · Web_Security_SUPER_Study_Note.md (§11) · WebAppSec_Masterclass_Progress.md (topic 13)
