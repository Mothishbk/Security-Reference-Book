<!-- status: done -->
## WEB-FXN-06 · Email verification {#web-fxn-06}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→24](#web-hunt-24) · [→25](#web-hunt-25) · **Checks** 11 (6×P1, 3×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · the verify step and the trust it grants — comprehensive. Benign proof only.

### Checks (priority order)

#### 🔴 **P1** Account usable without verifying
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup issues a verify link but doesn't actually block use until it's clicked.

1. Register and do NOT click the verify link; keep that session.
2. Drive each sensitive action in turn: log in, open authed APIs (/api/me), change email, request a reset, make a purchase, invite a teammate.
3. For each, note whether the server performs it or returns a "please verify" block — any that works means verification is cosmetic.
4. Test whether the unverified account can SSO-merge (sign in with Google on the same email).

~~~~text
PAYLOAD: (no payload — exercise the authed endpoints before clicking the link)
~~~~

**Confirm:** a trusted action succeeds on an unverified account.  
**Escalate:** trusted-but-unverified → pre-ATO.

#### 🔴 **P1** Verification flag flip / forced-verify
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the verify response or profile carries a verified flag the client trusts.

1. In Burp, enable response interception for the verify call; trigger verification and flip the flag in the response, then forward.
2. Separately, try verify-on-behalf: send the verify POST with YOUR valid token but the victim's user_id.
3. Decisive: re-read the profile/account state from the server (GET /api/me) — it must show verified, not just the UI.

~~~~text
PAYLOAD: {"email_verified":false → true} · 4xx → 200 · POST /verify {"user_id":<VICTIM>,"token":"<YOURS>"}
~~~~

**Confirm:** the account is server-side verified with no legitimate click.  
**Escalate:** trust abuse → pre-ATO / reset.

#### 🔴 **P1** Host-header poisoning of the verify link
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the emailed verify/activate link is built from the inbound Host.

1. In Repeater, take the signup or "resend verification" request and change Host to your domain; forward.
2. If pinned, add X-Forwarded-Host: attacker.com (also try X-Host, a duplicate Host, Host: target.com@attacker.com).
3. Read the delivered email's link — does its domain point at your host? If so, the victim's click sends the token to your server.

~~~~text
PAYLOAD: Host: attacker.com · X-Forwarded-Host: attacker.com
~~~~

**Confirm:** the verify link uses the attacker host.  
**Escalate:** token capture → ATO.

#### 🔴 **P1** Verify-code reuse / brute / default
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a short numeric verify code is checked.

1. Request a code for your account; send the verify endpoint to Intruder and fire ~100 guesses to test throttling.
2. If unthrottled, brute 000000–999999 (ffuf/Turbo Intruder); also try defaults, empty, null, array, and omitting the field.
3. Check whether the SAME code is accepted on /reset (code reuse across flows).

~~~~text
PAYLOAD: code=000000 · code[]=1 · {"code":null} · omit code · reuse the code on /reset
~~~~

**Confirm:** verification passes with a guessed/reused/empty code.  
**Escalate:** verify brute → reset brute → ATO.

#### 🟠 **P2** Verify token not bound / predictable
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** verification uses a link token.

1. Request many verify links and feed the tokens to Burp Sequencer to gauge entropy/structure.
2. Take YOUR valid token and submit it against the victim's account id (is it bound to the account?).
3. Reuse a token after it's already been consumed once.

~~~~text
PAYLOAD: Sequencer on ~50 verify tokens · use YOUR token on the VICTIM id · replay a used token
~~~~

**Confirm:** a foreign/predictable/reused token verifies an account.  
**Escalate:** verify-on-behalf → trust abuse.

#### 🟠 **P2** Change-email re-uses the verify weakness
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Email change triggers verification.

1. Change email and re-test all the above on the change-email verify.
2. Check whether the new address is trusted for reset before verification.

~~~~text
PAYLOAD: change email → re-test flag-flip / host-poison / code reuse
~~~~

**Confirm:** The change-email verify shares the weakness.  
**Escalate:** Email-change → reset → ATO.

#### 🟠 **P2** No rate limit on resend (email bomb)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a resend-verification endpoint has no throttle.

1. In Intruder, loop POST /verify/resend for one address and watch send volume (email bomb).
2. Run it across many addresses to combine with enumeration.

~~~~text
PAYLOAD: loop POST /verify/resend {"email":"victim@x.com"}
~~~~

**Confirm:** unthrottled verification emails / enumeration.  
**Escalate:** email bomb / enumeration.

#### 🟡 **P3** Injection in verify fields / email
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Email/name flow into queries/templates.

1. SQLi/NoSQLi in the email field; SSTI/HTML in a name rendered into the verify email.
2. Confirm evaluation.
3. Put SQLi/NoSQLi in the email field of the verify/resend call; watch for errors or a ~5s delay.
4. If your display name is interpolated into the verify email, inject an SSTI/HTML probe and read the delivered mail for 49 or a collector hit.

~~~~text
PAYLOAD: email=x' OR SLEEP(5)-- - · name={{7*7}} · name=<img src=//YOUR-COLLECTOR>
~~~~

**Confirm:** injection fires (delay/error) or the probe evaluates/renders in the email.  
**Escalate:** SQLi / SSTI / email-HTML injection.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** Confirm an email you don't own via leaked confirmation token · H1 #229619 (Shopify, 76 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the confirmation token/link is exposed in the response or next page when you request a change.

1. Change your email to the victim's address.
2. Read the confirmation token/URL from the HTTP response (not the victim's inbox).
3. Hit the confirm endpoint with it → you've verified an email you don't control.

**Confirm:** the account shows the victim's email as confirmed.  
**Impact:** arbitrary email verification → ATO / SSO abuse.

#### 🔴 **P1** Verification token exposed via API / monitoring endpoint · H1 #2712583 & #2387297 (Mozilla, 85/93 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** an API returns records including the unverified email's verification token, or the verify response is client-gated.

1. Add the victim's email for monitoring/association.
2. Call the data API (e.g. /api/v1/user/breaches) — the response includes the verification token for the unverified email.
3. Submit it to /verify-email?token=... → the victim's email is verified under your account.

**Confirm:** a victim-owned email becomes verified without their click.  
**Impact:** verification bypass → data access / ATO.
