<!-- status: done -->
## WEB-FXN-22 · Magic-link / passwordless login {#web-fxn-22}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→25](#web-hunt-25) · [→46](#web-hunt-46) · **Checks** 12 (5×P1, 5×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · passwordless email/SMS login — step-by-step. A magic link is a reset-token flow pointed at authentication, so the whole reset/token attack surface applies. Benign proof only, on two accounts you control (A=you, V=your victim). Tooling: Burp (Proxy/Repeater/Intruder/Sequencer), two inboxes, your collector.

### Checks (priority order)

#### 🔴 **P1** Token not bound to the account
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the magic link / login code carries (or the submit accepts) an email/user id alongside the token.

1. Request YOUR magic link and grab its valid token.
2. Request V's magic link so V is in a loggable state.
3. In Repeater, submit the consume request with V's email + YOUR token.
4. Check whether you land in V's authenticated session.

~~~~text
PAYLOAD: GET /auth/magic?token=<YOURS>&email=victim@x.com · POST /auth/magic {"token":"<YOURS>","email":"victim@x.com"}
~~~~

**Confirm:** your token authenticates V's account.  
**Escalate:** full ATO of anyone.

#### 🔴 **P1** Host-header poisoning of the magic link · H1 #226659 (Concrete CMS, reset-link pattern)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the emailed login link is built from the inbound Host.

1. In Repeater, send the "send magic link" request for V with Host changed to your domain.
2. If pinned, add X-Forwarded-Host: attacker.com (also try X-Host, a dual Host).
3. Read the delivered link — does its domain point at your host? If so, V's click sends the login token to your server.
4. Replay the token against the real consume endpoint to log in as V.

~~~~text
PAYLOAD: Host: attacker.com · X-Forwarded-Host: attacker.com
~~~~

**Confirm:** the emailed login link uses the attacker host.  
**Escalate:** token capture → 0-click ATO.

#### 🔴 **P1** Token leak (Referer / response / redirect) · H1 #2133308 (Liberapay, Referer-leak pattern)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the token sits in the URL and the landing page has outbound links/analytics, or the send API echoes the token.

1. Inspect the POST /auth/magic/send response body/JSON and any 30x Location for the token or full login URL.
2. Open the magic link, don't complete, click an outbound link / let analytics fire, and read the token from the cross-origin Referer.
3. Check a helper endpoint that "validates a token" and leaks the owner.

**Confirm:** a token or live session is handed back / leaked off-origin.  
**Escalate:** token leak → ATO.

#### 🔴 **P1** Weak / brute / reusable login token or OTP
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the link uses a short code, or a numeric OTP is an alternative to the link.

1. Request a code for your account; send the consume endpoint to Intruder and fire ~100 guesses to test throttling.
2. If unthrottled, brute the 4–6 digit space (ffuf/Turbo Intruder); also try defaults, empty, null, array, omitted.
3. Run Sequencer on a batch of link tokens for entropy/structure.
4. Test reuse: does the same token work twice / across the reset flow?

~~~~text
PAYLOAD: code=000000–999999 · token[]=1 · {"code":null} · replay a spent token
~~~~

**Confirm:** a guessed/reused/empty token authenticates.  
**Escalate:** ATO.

#### 🔴 **P1** Link doesn't expire / reusable after use or email change
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the login token isn't invalidated on use, reissue, expiry, or email/password change.

1. Generate a magic link and keep it unused; confirm it still logs in well past its stated lifetime.
2. Use it once, then replay the same link (should be single-use).
3. Request a second link; check the first is now dead. Change the account email; replay the old link.

**Confirm:** a stale/used token still authenticates.  
**Escalate:** delayed ATO even after the victim "secures" the account.

#### 🟠 **P2** Email-normalization / pre-ATO merge · H1 #1074047 (Bumble, email-trust pattern)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the account the magic link authenticates is matched by a raw email string, or a passwordless account merges with a password/OAuth account on the same email.

1. Request a magic link for a normalized variant of V's email (case, dots, +tag, trailing dot, unicode).
2. See whether logging in via that variant lands in V's canonical account, or pre-creates an account V later merges into.

~~~~text
PAYLOAD: Victim@x.com · victim+x@x.com · vic.tim@x.com · victim@x.com.
~~~~

**Confirm:** a variant link authenticates V's real account, or captures V's identity on their next login.  
**Escalate:** pre-ATO (0-interaction once V signs in).

#### 🟠 **P2** Open redirect in the post-login next param (token exfil)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the magic link carries a next/redirect/returnTo the app honours after consuming the token.

1. Set next to your domain; complete the link and watch whether the 30x (and any token/fragment) lands off-site.
2. Vary the shape (//, backslash, @, encoding) to bypass naive checks.

~~~~text
PAYLOAD: ?next=//evil.com · ?next=https://target.com@evil.com · ?next=%2f%2fevil.com
~~~~

**Confirm:** the post-login redirect lands on your domain (carrying token/session if in URL).  
**Escalate:** phishing / token theft.

#### 🟠 **P2** No rate limit on send (link bomb / enumeration)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the "send magic link" endpoint has no throttle.

1. In Intruder, loop POST /auth/magic/send for one address and watch send volume (email/SMS bomb; SMS-pumping cost).
2. Fire across many addresses to combine with enumeration.

~~~~text
PAYLOAD: loop POST /auth/magic/send {"email":"victim@x.com"}
~~~~

**Confirm:** unthrottled sends / enumeration.  
**Escalate:** email/SMS bomb, cost abuse.

#### 🟠 **P2** Old link not invalidated on reissue (concurrent tokens)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** requesting a new link should kill the previous one.

1. Request link A, then link B for the same account; try consuming A.
2. If A still works, multiple live login tokens exist at once (widens the capture window).

**Confirm:** an older link authenticates after a newer one is issued.  
**Escalate:** larger ATO window for leaked/older links.

#### 🟠 **P2** Response / flag manipulation on the consume step
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the client trusts the link-consume response to decide "logged in".

1. Submit an invalid/expired token; intercept the response and flip the success tell.
2. Validate server-side — the next authed call must return victim data, not just advance the UI.

~~~~text
PAYLOAD: "success":false → true · "valid":false → true · 401/400 → 200
~~~~

**Confirm:** a subsequent server request is authenticated.  
**Escalate:** client-trust auth bypass. Client-only flips the server ignores are not findings.

#### 🟡 **P3** User enumeration via the send endpoint
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the send response differs for a registered vs unregistered email.

1. Submit a known and an unknown email; diff body/status/timing in Comparer.
2. Script a tiny authorized sample if it leaks.

~~~~text
PAYLOAD: /auth/magic/send known@x.com vs nobody@x.com
~~~~

**Confirm:** registered vs unregistered addresses are distinguishable.  
**Escalate:** enumeration → targeting.

#### 🟡 **P3** Link grants extra trust (auto-verify / step-up skip)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** consuming a magic link also marks the email verified or skips 2FA.

1. On an unverified account, log in via magic link and check whether the email becomes verified and sensitive actions unlock.
2. On a 2FA account, check whether the magic-link path still enforces the second factor.

**Confirm:** the link over-grants trust (verification or 2FA bypass).  
**Escalate:** verification / 2FA bypass → ATO.
