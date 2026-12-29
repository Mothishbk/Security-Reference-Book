<!-- status: done -->
## WEB-IAM-02 · OAuth 2.0 Vulnerabilities {#web-iam-02}


> **Level** Advanced · **Prereqs** [Auth](#web-iam-01) · **Goal** abuse redirect_uri/state/token flaws for ATO.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/oauth)  
> **🔧 Payload bank** [OAuth and OpenID Connect (OIDC)](#web-hunt-27)

### At a glance
**Definition:** OAuth 2.0 is the industry-standard framework for **delegated authorization** — a client app requests limited access to a user's account on another app. Most bugs are an unchecked "return address": an unvalidated `redirect_uri` (steal the code) or a missing/weak `state` (login CSRF).
**Think of it like:** a valet who hands your car (account access) to whoever brings the matching ticket. If he never checks *where* to deliver it, an attacker says "deliver to my driveway".
**Maps to:** the drop-off address = `redirect_uri` · not checking it = the auth code/token delivered to the attacker.
**Placement:** OWASP **2025 A01/A07** (2021 A01) · **CWE-601 / CWE-352**

### How it works
**Terminology:** client application, resource owner (the user), authorization server, **redirect URI** (callback), scope, **state** (CSRF protection), response type, access token. Front channel (browser redirects, less secure) vs back channel (server-to-server, more secure).

**Grant types.** **Authorization code (recommended):** the auth request returns a `code` via the browser; the client exchanges it (with `client_secret`) server-side for a token. **Implicit:** returns the token directly in the redirect fragment — less secure. **OpenID Connect (OIDC):** an authentication layer on top of OAuth — adds a signed `id_token`, a userinfo endpoint, roles, and claims/scopes (OAuth does authorization, not authentication).

**Example authorization request:**
`GET /authorization?client_id=123&redirect_uri=https://client.com/callback&response_type=code&scope=openid%20profile&state=ae13d489bd0`

### Impact
Account takeover on the client application, or theft of the access granted to it.

### Where to look
"Log in with Google/GitHub/…" flows; confirm by proxying the login and finding an authorization endpoint with `client_id`, `redirect_uri`, `response_type`, `scope`, `state`.

### How to find it
Tamper `redirect_uri` to an attacker domain or open-redirect; remove or fix `state` and see if login still completes; test flawed scope validation and unprotected dynamic client registration (`/openid/register`).

### Exploitation SOP
- **Leaking codes/tokens:** `...&redirect_uri=https://attacker-server/callback&...` → the code/token lands on the attacker, who exchanges it.
- **Flawed CSRF (missing `state`):** generate a code with the attacker's account, then send the victim an exploit that completes the flow and links the attacker's social profile to the victim's account: `<iframe src="https://LAB/oauth-linking?code=ATTACKER-CODE">`.

**More techniques [PayloadsAllTheThings].**
- **`redirect_uri` validation bypass** (steal the code/token): try a path you control on the trusted host (open redirect chain), a sibling (`https://client.com.evil.com`, `https://client.com@evil.com`), path tricks (`/callback/../attacker`), or a localhost/`&redirect_uri=` second value — anywhere the provider's match is looser than exact.
- **XSS via `redirect_uri`** — if the value is reflected, `redirect_uri=javascript:alert(1)` or a `data:` URI can fire in the client.
- **Authorization-code reuse / no single-use** — replay a previously-used `code`; codes must be one-time and short-lived.
- **Token leak via `Referer`** — the `code`/`access_token` in the URL leaks to third-party scripts and analytics on the callback page.
- **Private-key / client-secret disclosure** in the client app or JS → forge tokens.

### Vulnerable vs secure code
```text
✅ strict exact-match allow-list of redirect_uri (on /authorization AND /token)
✅ enforce and verify state; PKCE for mobile/native clients
✅ resource server: token's client_id matches the requester; granted scope checked
```

### Prevention
**Providers:** whitelist/validate `redirect_uri`; enforce/verify `state`; ensure the token was issued to the requesting `client_id` and the scope matches. **Clients:** understand the flow; always use `state`; send `redirect_uri` to both endpoints; use **PKCE** where `client_secret` isn't safe; validate the `id_token`; store/transmit codes securely.

### Tools, commands & labs
Burp; PortSwigger OAuth labs; RFC 6749; "Hidden OAuth attack vectors".

### Interview Q&A
**Q: What's the main OAuth vulnerability and fix?** "An unvalidated `redirect_uri`: the attacker points it at their server, receives the victim's authorization code, exchanges it for a token, and takes over the account. A missing `state` allows login CSRF. The fix is an exact-match allow-list for `redirect_uri`, enforcing `state`, and using PKCE for native apps. Say 'code is exchanged for a token' — that's the authorization-code grant."

### Revision box
- OAuth = delegated authorization; most bugs = an unchecked return address.
- Attacks: unvalidated **`redirect_uri`** (code theft) · missing **`state`** (login CSRF).
- OIDC adds authentication (`id_token`).
- Fix: **exact `redirect_uri` allow-list + enforce `state` + PKCE**.

☐ `state` present and verified? ☐ `redirect_uri` strictly validated on both endpoints? ☐ Codes/tokens protected? ☐ Dynamic registration protected?

### Common mistakes & conflicts
- Validating `redirect_uri` only on `/authorization`, not `/token`.
- Implicit grant where the token is exposed in the browser.

### Related topics
[WEB-CLI-07 · Open redirect](#web-cli-07) · [WEB-IAM-04 · JWT](#web-iam-04) (OIDC `id_token`) · [WEB-CLI-02 · CSRF](#web-cli-02) (`state`)

### Sources
OAuth slide deck · Web_Security_Complete_Reference.docx (ch.14) · Web_Security_SUPER_Study_Note.md (§14) · WebAppSec_Masterclass_Progress.md (topic 9) · WebAppSec_Interview_Answer_Sheet.md (Part 9 OAuth) · [PayloadsAllTheThings] *OAuth Misconfiguration* (redirect_uri bypass/XSS, code reuse, Referer token leak, secret disclosure)
