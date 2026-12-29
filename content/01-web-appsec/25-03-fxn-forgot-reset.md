<!-- status: done -->
## WEB-FXN-03 · Forgot / reset password {#web-fxn-03}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→25](#web-hunt-25) · [→46](#web-hunt-46) · **Checks** 18 (9×P1, 7×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · the reset flow — the ATO engine, comprehensive and step-by-step. Prove benignly on your own two accounts (attacker@ + victim@ you both control). Tooling: Burp (Proxy/Repeater/Intruder/Sequencer), two inboxes, your collector.

### Checks (priority order)

#### 🔴 **P1** Token not bound to the account
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** reset uses a link/token and the final submit also takes an email/user id.

1. Request a reset for YOUR account; grab the valid token from your inbox.
2. Request a reset for the VICTIM account (that you control) so the account is in a resettable state.
3. In Repeater, send the final reset POST with the victim's email + YOUR token + a new password.
4. Try to log into the victim account with that new password.

~~~~text
PAYLOAD: POST /reset {"token":"<YOURS>","email":"victim@x.com","password":"New1!"}
~~~~

**Confirm:** your token resets the victim's password.  
**Escalate:** full ATO of anyone.

#### 🔴 **P1** Host-header / link poisoning
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the emailed reset link is built from the inbound Host.

1. In Repeater, send forgot-password with Host changed to your domain; read the delivered link's domain.
2. If pinned, add X-Forwarded-Host: attacker.com (also try X-Host, dual Host, Host: target.com@attacker.com).
3. When the link points at your host, a victim click sends their token to your server — capture it there.

~~~~text
PAYLOAD: Host: attacker.com · X-Forwarded-Host: attacker.com
~~~~

**Confirm:** the emailed reset link targets the attacker host.  
**Escalate:** token capture → 0-click ATO (see chain #226659).

#### 🔴 **P1** Weak / brute / reusable reset code
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a short numeric OTP resets the password.

1. Request a code for your test account; in Intruder, measure whether the verify endpoint throttles.
2. If not, brute the full 4–6 digit space (ffuf/Intruder); also try defaults, empty, and array forms.
3. Test reuse: can the email-verify code be used as the reset code? Can a spent code be replayed?
4. Run Sequencer on several codes to gauge entropy/predictability.

~~~~text
PAYLOAD: code=000000…999999 · code[]=1 · reuse the verify code · empty code=
~~~~

**Confirm:** a guessed/reused/empty code completes the reset.  
**Escalate:** ATO.

#### 🔴 **P1** Token leak (response / redirect / Referer)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the forgot/reset API returns data or the token sits in the URL on a page with outbound links.

1. Inspect the POST /forgot response body, JSON, and any 30x Location for the token or full reset URL.
2. Open the reset link, don't change the password, click an outbound link / let analytics fire, and read the token from the cross-origin Referer.
3. Check for a helper endpoint that "validates a token" and leaks the owner email.
4. Check whether completing reset auto-logs-in (a 2FA skip).

~~~~text
PAYLOAD: inspect JSON/redirect/Referer of /forgot and /reset
~~~~

**Confirm:** a token or a live session is handed back / leaked.  
**Escalate:** ATO / 2FA skip (see chain #2133308).

#### 🔴 **P1** Account / email parameter tampering
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the reset submit carries email/user id alongside the token.

1. Duplicate the email/user_id param so validator and logic may read different copies.
2. Send array/object forms; point the reset at the victim while holding your own valid token.
3. Confirm the victim's password changed.

~~~~text
PAYLOAD: email=you@x.com&email=victim@x.com · {"user_id":<VICTIM>} · email[]=you@x.com&email[]=victim@x.com
~~~~

**Confirm:** parameter pollution redirects the reset to the victim.

#### 🟠 **P2** No rate limit on reset request (email bomb / abuse)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the request-reset endpoint has no throttle.

1. In Intruder, fire many POST /forgot for one address and watch send volume (email bomb).
2. Fire across many addresses to combine with enumeration.

~~~~text
PAYLOAD: loop POST /forgot {"email":"victim@x.com"}
~~~~

**Confirm:** unthrottled reset emails / enumeration.  
**Escalate:** email bomb / enumeration.

#### 🟠 **P2** Token expiry / reuse / invalidation
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a reset token's lifecycle is sloppy.

1. Use a token after its stated expiry; replay a token after it's already been used once.
2. Generate token A, then request token B; check whether A is invalidated by the reissue.
3. Change the password, then try the old token again.

~~~~text
PAYLOAD: replay a used token · use an expired token · use token A after B is issued
~~~~

**Confirm:** a token works past its intended lifecycle.  
**Escalate:** delayed ATO window (see chain #8082).

#### 🟠 **P2** Reset doesn't kill sessions / 2FA
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a reset should clear old sessions and re-require 2FA.

1. Log in on a second browser; keep that session.
2. Reset the password from the first; replay an authed request in the second browser.
3. Check whether completing the reset skips/strips 2FA on next login.

~~~~text
PAYLOAD: replay a pre-reset session cookie · reset → is 2FA still enforced?
~~~~

**Confirm:** a pre-reset session survives, or 2FA is skipped after reset.  
**Escalate:** attacker persistence / 2FA bypass.

#### 🟠 **P2** User enumeration via reset
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** reset responses differ for known vs unknown emails.

1. Submit a known and an unknown email; diff body/status/timing in Comparer.
2. Script a tiny authorized sample if it leaks.

~~~~text
PAYLOAD: /forgot known@x.com vs nobody@x.com
~~~~

**Confirm:** valid vs invalid addresses are distinguishable.  
**Escalate:** enumeration → targeting.

#### 🟡 **P3** Injection in reset fields / email
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the email/token flows into a query or the reset email template.

1. Put SQLi/NoSQLi in the email field of /forgot; watch for errors or a time delay.
2. If your display name is interpolated into the reset email, inject an SSTI/HTML probe and read the delivered mail.

~~~~text
PAYLOAD: email=x' OR SLEEP(5)-- - · name={{7*7}} · name=<b>x</b>/<img src=//YOUR-COLLECTOR>
~~~~

**Confirm:** injection fires (delay/error) or the probe evaluates/renders in the email.  
**Escalate:** SQLi / SSTI / email-HTML injection.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** Host-header poisoning of the reset link → token to attacker host → ATO · H1 #226659 (Concrete CMS)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the reset email link is built from the request Host.

1. In Repeater, send the forgot-password request for the victim with Host: attacker.com (or X-Forwarded-Host: attacker.com).
2. The victim receives a reset mail whose link points at your host.
3. When they click it, the token hits your server log → copy it.
4. Submit the real reset endpoint with that token + a new password.

**Confirm:** the emailed reset link uses the attacker host.  
**Impact:** token capture → full ATO.

#### 🔴 **P1** Reset token leaked via Referer to a third party → ATO · H1 #2133308 (Liberapay)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the reset page embeds external links/analytics and the token sits in the URL.

1. Request a reset and open the link; do NOT change the password.
2. With Burp recording, click any outbound link (or let analytics/CDN fire).
3. Find the request to the third-party origin and read the full reset token in its Referer header.

**Confirm:** the full reset token appears in a cross-origin Referer.  
**Impact:** token leak → ATO.

#### 🔴 **P1** IDOR email-change → forgot-password → ATO · H1 #950881 (Atavist) · #969223 (DoD)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the account-email update keys off a user/account ID in the request.

1. In your own account's email-change request, swap the id/user_id to the victim's.
2. Set the victim's email to one you control; forward and confirm 200.
3. Trigger forgot-password for the victim → the reset mail arrives in your inbox.
4. Reset and log in.

**Confirm:** the victim's account email is now yours and you can reset it.  
**Impact:** IDOR → ATO.

#### 🔴 **P1** Locked/hidden email field editable via API → reset to attacker email · H1 #3766455 (Yelp, 76 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a field the UI shows as locked is still writable through the raw API.

1. Capture the profile/info API call; set email=attacker@example.com despite the UI lock; expect 200.
2. A reset mail lands in the attacker inbox; set a new password with no old-password check.
3. Log in with the rewritten email + chosen password.

**Confirm:** a reset link reaches the attacker mailbox for the victim's account.  
**Impact:** ATO via silently-editable email.

#### 🟠 **P2** Reset link does not expire / reusable after use or email change · H1 #8082 · #22858 · #243594
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** old reset tokens aren't invalidated on reissue, use, or email/password change.

1. Generate a reset link for your test account and keep it unused.
2. Change that account's email or password (simulating the victim securing it).
3. Replay the original link — if it still sets a password, the token outlived it.

**Confirm:** a stale/used token still changes the password.  
**Impact:** delayed ATO even after the victim "secures" the account.

#### 🟠 **P2** CSRF on the reset-submit (set new password) · H1 #1086752 (OpenMage)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the "set new password" POST (post-token) has no/weak anti-CSRF and the token is reusable/in-session.

1. Burp → Generate CSRF PoC posting password+confirmation to the reset-submit endpoint.
2. If the token is in the session/URL and reusable, the victim's click sets a known password.

**Confirm:** the password changes cross-site with no CSRF token.  
**Impact:** CSRF → ATO.

#### 🟠 **P2** Reset token weak / returned in response / response-manipulated
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the token is short/sequential/time-seeded, echoed in the response, or a client-gated "code correct?" step.

1. Request several resets; run the tokens through Sequencer for entropy.
2. Inspect the /forgot response body/JSON for the token or reset URL.
3. If a code-check step is client-gated, flip its response and validate server-side.

**Confirm:** a token is guessable, disclosed, or the check is bypassable.  
**Impact:** ATO.
