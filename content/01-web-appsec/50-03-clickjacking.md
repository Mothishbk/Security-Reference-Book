<!-- status: done -->
## WEB-CLI-03 · Clickjacking {#web-cli-03}


> **Level** Beginner · **Prereqs** [Same-Origin](#web-fnd-02) · **Goal** frame a sensitive action and stop it with headers.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/clickjacking)  
> **🔧 Payload bank** [Clickjacking (UI Redressing)](#web-hunt-62)

### At a glance
**Definition:** clickjacking (UI redressing) fools a user into clicking one thing when they're actually clicking another — the attacker overlays a transparent framed copy of the target site over decoy content, so the victim's clicks reach the hidden real page while authenticated to it.
**Think of it like:** a transparent "prize wheel" sheet laid over the real reception desk; you click SPIN but the click lands on "transfer my deposit".
**Maps to:** the transparent sheet = the real page in an invisible iframe · the click passing through = UI redressing on the logged-in page.
**Placement:** OWASP **2025 A02 Misconfiguration** · **CWE-1021**

### How it works
**Types:** **likejacking** (steal clicks into social "likes"), **cookiejacking** (UI interactions that hand the attacker browser cookies), **filejacking** (trick the user into giving local-filesystem access). A well-known real case was the Facebook clickjacking attack.

### Impact
Depends on the attacker's goal — any sensitive one-click action (delete account, transfer, grant permission) performed by the victim's authenticated session.

### Where to look
Pages with sensitive one-click actions and no framing protection (`X-Frame-Options` / CSP `frame-ancestors`).

### How to find it
**Black-box:** visit pages and check response headers for `X-Frame-Options` and CSP `frame-ancestors`. If XFO is `deny`/`sameorigin` or `frame-ancestors` is `'none'`/`'self'`, likely not vulnerable; if it lists domains, review wildcards. Try loading the page in an `<iframe>` — if it renders, it's framable. **White-box:** check whether the framework/library has framing defences configured.

### Exploitation SOP
```html
<style>
  iframe { position:relative; width:1000px; height:1000px; opacity:0.000001; z-index:2; }
  div    { position:absolute; top:515px; left:50px; z-index:1; }
</style>
<div>CLICK ME</div>
<iframe src="https://web-security-academy.net/my-account"></iframe>
```
Bypass frame-busting scripts: `<iframe sandbox="allow-forms" src="https://<lab>/my-account"></iframe>`.

**More techniques [PayloadsAllTheThings].**
- **Button/form hijacking** — line a decoy button up over a specific action button (delete account, transfer, "make admin"), prefilling hidden iframe form fields via URL params so a single click submits.
- **Drag-and-drop** redressing — trick the victim into dragging a token/value between frames (used where a click alone isn't enough).
- **Invisible-frame tuning** — `opacity:0.0` with precise `top`/`left`/`z-index`; test with `opacity:0.1` first to align, then drop it.
- **Prevention that actually works:** `Content-Security-Policy: frame-ancestors 'none'` (or an allow-list) — the modern replacement for `X-Frame-Options: DENY`; JS frame-busting is bypassable (see `sandbox` above) and is defence-in-depth only.

### Vulnerable vs secure code
```text
✅ Content-Security-Policy: frame-ancestors 'self';   (or 'none')
✅ X-Frame-Options: DENY   (or SAMEORIGIN)   +   SameSite cookies
```

### Prevention
Three mechanisms as defence in depth:
- **`X-Frame-Options`**: `deny` (no framing) or `sameorigin`. (`allow-from` is obsolete; per-page; no multiples.)
- **CSP `frame-ancestors`**: `'none'` (no framing), `'self'`, or an allow-list. (Not supported by some old browsers.)
- **SameSite cookies** (`Strict`/`Lax`) — part of defence in depth; won't help if the attack needs no authentication.

### Tools, commands & labs
Burp Clickbandit (point-and-click PoC generator); WAVS. Clickjacking slide deck; PortSwigger clickjacking labs.

**Framability check [PortSwigger].**
```bash
# no framing header back = page is likely framable
curl -s -I https://TARGET/ | grep -iE 'x-frame-options|content-security-policy'
```

### Interview Q&A
**Q: What is clickjacking and how do you stop it?** "The attacker loads the real site in an invisible iframe over bait, so the victim's real click lands on a hidden button like 'delete account', carrying their session. The fix is to stop framing with CSP `frame-ancestors 'self'` or `'none'`, plus `X-Frame-Options: DENY/SAMEORIGIN`, and SameSite cookies as a layer."

### Revision box
- Clickjacking = invisible iframe steals a click (CWE-1021).
- Types: likejacking, cookiejacking, filejacking.
- Fix: **CSP `frame-ancestors 'self'/'none'` (+ X-Frame-Options, SameSite)**.

☐ Missing XFO and CSP `frame-ancestors`? ☐ Page can be framed? ☐ Sensitive one-click action reachable?

### Common mistakes & conflicts
- Relying on JavaScript frame-busting (bypassable with `sandbox`).
> ⚠ 2025 "Clickjacking 2.0" research abused SVG-filter pipelines to read framed pixels and demonstrated DOM-based extension clickjacking against password managers — frame protections remain necessary.

### Related topics
[WEB-FND-02 · Same-Origin Policy](#web-fnd-02) · [WEB-CLI-02 · CSRF](#web-cli-02) · [WEB-CLI-01 · XSS](#web-cli-01)

### Sources
Clickjacking slide deck · Web_Security_Complete_Reference.docx (ch.16) · Web_Security_SUPER_Study_Note.md (§12) · WebAppSec_Masterclass_Progress.md (topic 11) · [PayloadsAllTheThings] *Clickjacking* (button/form & drag-drop hijacking, `frame-ancestors` guidance)
