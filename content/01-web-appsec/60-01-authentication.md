<!-- status: done -->
## WEB-IAM-01 · Authentication Vulnerabilities {#web-iam-01}


> **Level** Intermediate · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** break login/reset/MFA logic.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/authentication)  
> **🔧 Payload bank** [Authentication Bypass](#web-hunt-24) · [Password Reset Vulnerabilities](#web-hunt-25) · [Weak Passwords](#web-hunt-26) · [Session Management](#web-hunt-29) · [Multi-Factor Authentication (2FA/MFA) Bypass](#web-hunt-30)

### At a glance
**Definition:** flaws in how an app proves who a user is — weak passwords, no lockout, username enumeration, credentials over HTTP, guessable reset tokens, missing MFA, insecure credential storage.
**Think of it like:** a lazy doorman who accepts weak ID, never locks anyone out after 50 wrong guesses, says "no guest by that name" (confirming which names exist), and hands out predictable spare keys.
**Maps to:** the doorman = the login mechanism · the lax checks = weak passwords, no lockout (brute force), enumeration errors.
**Placement:** OWASP **2025 A07 Authentication Failures** (2021 A07) · **CWE-287 / CWE-307 / CWE-620**

### How it works
**Common vulnerabilities:** weak password requirements (short/blank, dictionary, password = username, defaults, no/weak MFA); improper restriction of auth attempts (brute force on login, OTP/MFA, change-password); verbose errors (username enumeration); credentials over unencrypted HTTP; insecure forgot-password; defects in multistage login (a step that trusts a changeable account cookie); insecure credential storage.

**Password-storage comparison (from the source)**

| Algorithm | "Password1!" stored as |
|---|---|
| None (plaintext) | `Password1!` |
| AES256 + Base64 (reversible) | `jc2ZRviEVUuLV7Lj…` |
| MD5 (weak hash) | `0cef1fb10f60529028a71f58e54ed07b` |
| SHA256 (unsalted) | `1D707811988069CA…` (reversible via rainbow tables) |

Correct: **slow, salted** hash (bcrypt / scrypt / Argon2).

### Impact
Access/modify/delete other users' data; account takeover.

### Where to look
Login, signup, password-reset and change-password pages; OTP/MFA steps; any credential transmission.

### How to find it
- **Weak complexity:** register accounts with weak passwords to learn the rules.
- **No lockout:** ~10 bad attempts, then a correct one — if it works, no lockout → brute force (Hydra, Burp Intruder).
- **Enumeration:** compare responses for valid-user/invalid-password vs invalid-user (status, redirect, text, HTML, timing).
- **Credential transmission:** watch traffic for credentials in URL/cookie/response; check HTTP→HTTPS redirect.
- **Forgot-password:** walk the flow in a proxy; check enumeration, brute force, predictable/long-lived reset URLs.
- **Multistage login:** check whether a step trusts a changeable cookie.
- **Storage:** if the password is ever sent to the client, storage is likely insecure.

### Exploitation SOP
1. **Enumerate usernames** via response differences (message, status, redirect, timing) on login, signup and reset.
2. **Brute-force / spray** where there's no lockout: credential stuffing, or one common password across many users (**password spraying** dodges per-account lockout). Watch for lockout that leaks via timing even when the message is generic.
3. **Reset-flow attacks:** predictable/sequential or long-lived reset tokens; reset-link **Host-header poisoning** ([SRV-05](#web-srv-05)); reusing a token; account takeover by changing the email mid-flow.
4. **MFA bypass:** brute-force the OTP where it isn't rate-limited; skip the MFA step by going straight to the post-MFA endpoint; check whether the "remember me" cookie or a changeable `account`/`username` cookie carries identity in a **multistage** login.
5. **Brute-force protection bypass:** rotate `X-Forwarded-For`, change case/padding of the username to dodge counters, or exploit lockout that only counts consecutive failures.

**Account-takeover via the reset/email flow [PayloadsAllTheThings].**
- **Inject a second recipient** so the reset mail (and token) also reaches you: parameter pollution `email=victim@x.com&email=hacker@x.com`; array `{"email":["victim@x.com","hacker@x.com"]}`; CRLF carbon-copy `email=victim@x.com%0d%0acc:hacker@x.com`; separators `victim@x.com,hacker@x.com` / `|` / space.
- **Username collision** — register `"admin "` (leading/trailing space or a Unicode-normalising homoglyph); request reset for *your* lookalike, then use the token against the real account.
- **Token leak** — reset token in the response body, in the `Referer` sent to third-party assets, or weakly generated (timestamp/userID/short sequence → predictable); test reuse and expiry.
- **IDOR in the change-password/change-email API** — swap the `email`/`userId` in the request to set another user's credential.

### Vulnerable vs secure code
```python
hashlib.md5(password.encode())                         # ❌
bcrypt.hashpw(password.encode(), bcrypt.gensalt())     # ✅ slow + salted
```

### Prevention
MFA wherever possible; change default credentials; HTTPS for credentials; POST (not GET) for credentials; salted cryptographically-secure hashing; identical generic error messages; NIST 800-63-b password policy; strength checker (zxcvbn); robust brute-force protection on all auth pages; audit verification logic.

### Tools, commands & labs
Hydra, Burp Intruder; WAVS. Authentication slide deck; PortSwigger authentication labs.
- **TryHackMe machine:** [WEB-THM-01 · Hammer](#web-thm-01) — OTP brute-force (crunch + ffuf) against a ~160 s code, **rate-limit bypass with `X-Forwarded-For`**, lockout + machine reset, and short-cookie-expiry session persistence.

### Interview Q&A
**Q: Five things to check on a login form?** "Username enumeration via differing errors or timing; account lockout / rate limiting; HTTPS; reset-token randomness and expiry; and MFA. For storage, passwords must be a slow salted hash like bcrypt or Argon2, never plaintext or MD5."

### Revision box
- Auth flaws = weak passwords, no lockout, enumeration, creds over HTTP, weak reset, no MFA (CWE-287/307).
- Fix: **MFA + HTTPS + POST + salted slow hash + generic errors + rate limit/lockout**.
- Enumeration leaks via errors *and* timing.

☐ Weak passwords accepted? ☐ No lockout/rate-limit? ☐ Enumeration via errors/timing? ☐ Creds over HTTP or in URL/cookie? ☐ Reset tokens guessable/long-lived? ☐ Multistage step trusts a cookie?

### Common mistakes & conflicts
- Different errors for "no such user" vs "wrong password".
- SHA-256 (unsalted) for passwords — reversible via rainbow tables.

### Related topics
[WEB-INJ-03 · LDAP Injection](#web-inj-03) (auth-bypass vector) · [WEB-IAM-04 · JWT](#web-iam-04) · [WEB-SRV-05 · Host Header](#web-srv-05) (reset poisoning) · [WEB-FND-04 · HTTP & encoding](#web-fnd-04)

### Sources
Authentication slide deck · Web_Security_Complete_Reference.docx (ch.8) · Web_Security_SUPER_Study_Note.md (§7) · WebAppSec_Interview_Answer_Sheet.md (Part 9) · WebAppSec_Masterclass_Progress.md (topic 6) · [PayloadsAllTheThings] *Account Takeover* (reset-email injection, username collision, token-leak/weak-token, change-password IDOR)
