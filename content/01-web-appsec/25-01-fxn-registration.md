<!-- status: done -->
## WEB-FXN-01 · Registration / Signup {#web-fxn-01}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→24](#web-hunt-24) · [→41](#web-hunt-41) · [→45](#web-hunt-45) · **Checks** 18 (8×P1, 7×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · account-creation attack surface — comprehensive, step-by-step. Benign proof only — prove and stop. Tooling assumed: Burp (Proxy + Repeater + Intruder/Turbo Intruder), a throwaway inbox, and your own out-of-band collector (Burp Collaborator / interactsh).

### Checks (priority order)

#### 🔴 **P1** Mass-assignment (role / verified / plan / balance)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup binds the whole request body to the user model (Rails User.new(params), Node {...req.body}, Laravel create($request->all())). Tell: the response echoes fields you didn't send, or the ORM is mass-assignment-style.

1. In Burp Proxy, create one normal account and catch the signup POST. Right-click → Send to Repeater.
2. List exactly the fields the form sends (e.g. email, password, name). These are your baseline.
3. Add privileged keys the UI never shows, guessing names from the app's stack/conventions. Add several at once first, then bisect which one sticks.
4. If the body is form-encoded, also resend as JSON (Content-Type: application/json) — the binder often differs between parsers.
5. Complete signup, log in, then GET /api/me (or open Profile) and diff against a clean account. Only a value on a fresh server read counts.

~~~~text
PAYLOAD (JSON): {"email":"a@x.com","password":"P@ssw0rd!23","name":"x","role":"admin","is_admin":true,"email_verified":true,"confirmed":true,"plan":"enterprise","balance":99999,"org_id":1}
ALT KEY SHAPES: role[]=admin · user[role]=admin · "roles":["admin"] · "isAdmin":1 · "account_type":"staff"
~~~~

**Confirm:** a privileged attribute is present on a fresh profile/API read — not merely reflected in the signup response.  
**Escalate:** self-granted admin / pre-verified / free credit → privilege escalation.

#### 🔴 **P1** Pre-registration / email-normalization takeover
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** uniqueness is a raw string match on email (no canonicalization) and SSO/first-login later "merges by email". Tell: John@x.com and john@x.com are treated as different at signup.

1. Register the victim's address in a normalized variant that the login/SSO layer will later fold back to the real one.
2. Set a password you control and complete signup (verify from your own inbox if the variant is deliverable to you, e.g. the +tag).
3. Wait for / simulate the victim arriving via SSO or normal signup on the canonical address.
4. Log in with the password you set and check whether you're now in the victim's merged account.

~~~~text
PAYLOAD (variants of victim@x.com): Victim@x.com (case) · victim+anything@x.com (+tag) · vic.tim@x.com (gmail dots) · victim@x.com. (trailing dot) · victim@x.com  (trailing space) · vıctim@x.com (dotless-ı unicode) · victím@x.com (accented)
~~~~

**Confirm:** two different inputs resolve to one account, or your pre-made account captures the victim's identity after their login/SSO.  
**Escalate:** pre-account-takeover (0-interaction once the victim signs in).

#### 🟠 **P2** Weak password & client-only policy
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the password policy (length, complexity) is shown in JS but the API is the real gate. Tell: the strength meter is client-side.

1. Capture the signup POST in Repeater. Replace the password with a trivial value and send — you're bypassing the JS entirely.
2. Test the minimum: single char, empty string, whitespace-only. Note which the server accepts (create then try to log in with it).
3. Test truncation/overflow: a 1-char password vs a 2000-char one; a null byte mid-string to see if storage truncates.
4. Re-login with the weak value to prove it's actually usable, not just accepted.

~~~~text
PAYLOAD: password=a · {"password":""} · password=%20%20%20%20%20%20 · password=%00longstring · password=<2000 A's>
~~~~

**Confirm:** a password weaker than the stated policy is accepted server-side AND logs in.  
**Escalate:** trivial credential-stuffing / brute surface for every account.

#### 🟡 **P3** User / email enumeration
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup (or its live "email available?" check) answers differently for a registered vs unregistered address. Tell: "email already in use" vs "we'll send a link".

1. Submit a known-registered email and an obviously-unregistered one through the same endpoint; keep everything else identical.
2. In Burp, compare the two responses with Comparer: body text, status code, JSON fields, redirect target, and timing (Response received time).
3. Find the live POST /api/check-email (or /validate) that fires as you type the address — it usually leaks the cleanest oracle.
4. If any field differs, load a small test list into Intruder and confirm it classifies reliably (keep the sample tiny and authorized).

~~~~text
PAYLOAD: POST /api/check-email {"email":"known@x.com"} vs {"email":"nobody@x.com"} — diff exists/available/message/status/time.
~~~~

**Confirm:** registered vs unregistered addresses are reliably distinguishable from the response.  
**Escalate:** feeds credential-stuffing and targeted password-reset.

#### 🔴 **P1** Account usable without email verification
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup sends a verify link but doesn't actually block use until it's clicked.

1. Register, then do NOT click the verify link.
2. In that unverified session, exercise each sensitive action in turn: log in, open authed APIs, change email, request a password reset, make a purchase, invite a teammate.
3. For each, note whether the server performs it or returns a "please verify" block. One that works = verification is cosmetic.
4. Specifically test whether you can change the email on an unverified account (feeds the CSRF-before-confirm chain below).

~~~~text
PAYLOAD: (no payload — drive the authed endpoints directly before verifying)
~~~~

**Confirm:** a trusted action succeeds on an unverified account.  
**Escalate:** trusted-but-unverified account seeds pre-ATO and spam/abuse.

#### 🔴 **P1** Response / flag manipulation at signup
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the client reads the signup response to decide "logged in", "verified", or role. Tell: a multi-step JS signup that branches on a JSON field.

1. In Burp, turn on Proxy → Response interception (or use a match/replace rule) for the signup request.
2. Submit signup with the victim's existing email (or a normal one) and intercept the RESPONSE.
3. Flip the tell the client keys off, then forward.
4. Critically: make the NEXT authed server call (e.g. GET /api/me) and confirm the server honours the flipped state. A UI that merely advances is not a finding.

~~~~text
PAYLOAD (response edits): "success":false → true · "email_verified":false → true · "role":"user" → "admin" · status line 400 → 200 / 409 → 200
~~~~

**Confirm:** a subsequent server request is authenticated/elevated because of the flip.  
**Escalate:** privesc / verification skip / 0-click ATO (see the IBM chain below).  
**Note:** client-only flips the server ignores are not findings.

#### 🟠 **P2** CSRF on registration
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the signup POST has no anti-CSRF token, or the token isn't validated.

1. In Repeater, delete the CSRF token (and its cookie) and confirm signup still succeeds.
2. Use Burp → Engagement tools → Generate CSRF PoC to build an auto-submitting cross-origin form.
3. Load that PoC in a logged-out browser; if it registers, it's exploitable (forced-registration / login-CSRF seed / spam).

~~~~text
PAYLOAD: <form action="https://target/signup" method="POST">…hidden fields…</form><script>document.forms[0].submit()</script>
~~~~

**Confirm:** registration completes cross-site with no valid token.  
**Escalate:** forced-login / account-linking chains.

#### 🟠 **P2** Open redirect via the post-signup next / redirect param
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup/confirm carries a return URL (next, redirect, returnUrl, continue).

1. Set the param to your domain and complete signup/confirm; watch the 30x Location.
2. If a naive block exists, vary the shape to bypass it.
3. In an SSO signup, check whether the redirect carries the OAuth code/token off-site.

~~~~text
PAYLOAD: ?next=//evil.com · ?next=https://target.com@evil.com · ?next=/\evil.com · ?next=https:evil.com · ?next=https://target.com.evil.com
~~~~

**Confirm:** the post-signup redirect lands on your domain.  
**Escalate:** phishing; OAuth code/token theft in SSO signup.

#### 🟠 **P2** Username impersonation (unicode / homoglyph / whitespace)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** display names/usernames aren't normalized or uniqueness is case/space-sensitive.

1. Register a name that renders like a trusted one — admin, support, billing — using a homoglyph, trailing space, or zero-width char.
2. Check how it appears in the UI, emails, and @-mentions vs the real account — is it distinguishable?

~~~~text
PAYLOAD: аdmin (Cyrillic а U+0430) · admin  (trailing space) · admin (zero-width space U+200B) · Admin (case)
~~~~

**Confirm:** your account is presented as a trusted name.  
**Escalate:** social engineering / trust abuse / support impersonation.

#### 🟡 **P3** Internal / disposable / plus-address signup for privilege
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** signup grants extra trust based on the email domain (auto-join org, staff features).

1. Sign up with an @target.com or partner-domain address and see if you auto-join an org or unlock staff UI.
2. Where corporate domains are required, test whether +tag or disposable domains slip past the filter.

~~~~text
PAYLOAD: attacker@target.com · attacker@partner-domain.com · attacker+test@target.com · disposable @mailinator.com
~~~~

**Confirm:** a domain-based rule grants privilege or org membership it shouldn't.  
**Escalate:** privilege escalation via email domain / tenant join.

#### 🟠 **P2** Parameter pollution / content-type confusion
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** validation and binding disagree about which copy of a field wins, or which content-type is parsed.

1. Duplicate a field so validator and binder may read different copies (role=user&role=admin).
2. Send arrays/objects where a scalar is expected (role[]=admin).
3. Switch the Content-Type (form ↔ JSON ↔ multipart) for the same request to smuggle a field past a validator that only checks one format.
4. Re-read your profile to see which copy/type the server persisted.

~~~~text
PAYLOAD: role=user&role=admin · role[]=admin · resend the form body as a JSON object with the extra key
~~~~

**Confirm:** a polluted/retyped field changes the created account.  
**Escalate:** mass-assignment / validation bypass.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real, specific chains seen in disclosed HackerOne reports — not generic classes. Reproduce the recon/observe steps freely; green-light before any state-changing exploit step, and prove benignly then stop.

#### 🔴 **P1** Re-registration of an existing email → username leak → reset → ATO · H1 #785833 (Reddit)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the same email can be registered more than once — no hard "email already in use" stop.

1. You register the victim's email victim@gmail.com under username attacker1 and verify it from your own inbox.
2. The victim later signs up the same victim@gmail.com as user1.
3. Call the "email → my usernames" feature (e.g. /username): every username tied to that address is mailed to you, leaking user1.
4. Request a password reset for user1 — the reset mail lands in your inbox because your email is on file for it.
5. Set a new password via the link → full takeover.

**Confirm:** you log in as the victim's username.  
**Impact:** 0-interaction ATO + private data/chat exposure.

#### 🔴 **P1** Pre-confirm email change → confirmation-link mis-delivery → arbitrary email confirm → SSO master-password ATO · H1 #791775 (Shopify, 1922 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** you can change your account email after signup but before confirming the original one.

1. Sign up a trial with attacker@gmail.com.
2. In Profile, change the email to victim@target.com and save — before confirming attacker@.
3. The mailer mistakenly sends victim@'s confirmation link to the stored/old address (attacker@).
4. Click it → you've now confirmed an email you don't own.
5. Use the SSO "integrate your accounts" prompt to set a master password across every store under that email → ATO of all of them.

**Confirm:** the owner email reads as the victim's and you control their instance.  
**Impact:** critical ATO via arbitrary email confirmation + SSO merge.

#### 🔴 **P1** Hidden EmailAddress param swap on provision endpoint → auto-login into existing account + trial reset · H1 #2718253 (Insightly, 148 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a provisioning endpoint (e.g. /signup/provisionuser) trusts an EmailAddress body field the UI never exposes.

1. Begin signup with any email; fill name/password.
2. Intercept the provision request and set EmailAddress to the victim's existing account email.
3. Submit → you're redirected straight into the targeted account, and a fresh 15-day trial reopens.

**Confirm:** you land authenticated in an account you didn't create.  
**Impact:** ATO of existing accounts + trial/limit-reset abuse.

#### 🔴 **P1** Response manipulation on the exist-email / success signal → 0-click ATO · H1 #1994227 (IBM, critical)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the client trusts the register response ("email exists" / success flag / status code) to gate the next step.

1. Register with the victim's existing email; the server returns an error / "exists" response.
2. Intercept that response and flip the signal to success — 409/400 → 200, "exists":true → false, "success":false → true.
3. The client proceeds to issue or trust a session for that email → takeover with no victim interaction.
4. Validate server-side: the next authed call must actually succeed, not just the UI.

**Confirm:** a subsequent server request is authenticated as the victim.  
**Impact:** 0-click ATO (critical).  The disclosed write-up is no longer public, but this is the exact response-manipulation-on-exist-email chain.

#### 🟠 **P2** SSTI in First Name → executed in the server-rendered welcome email → RCE · H1 #1104349 (Glovo, high)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a signup field (First Name) is interpolated into a server-side email/template.

1. Sign up with First Name set to a template probe.
2. The welcome/promo email is rendered server-side — check it for an evaluated result.
3. If it evaluates, fingerprint the engine, then escalate to RCE with a benign marker only.

~~~~text
PAYLOAD: {{7*7}} · ${7*7} · #{7*7} · <%= 7*7 %>
~~~~

**Confirm:** the email body shows 49.  
**Impact:** SSTI → RCE. Prove-and-stop at the arithmetic marker — do not run OS commands.

#### 🟠 **P2** HTTP request smuggling on the registration endpoint · H1 #866382 (Brave, high)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the register endpoint (e.g. POST /registrations.json) sits behind a front-end/back-end pair with desync-able parsing.

1. Run a desync probe (CL.TE / TE.CL) with Burp's single-packet / Turbo Intruder against the endpoint.
2. Look for a timing or response-queue signal — benign only, no cross-user capture.

**Confirm:** a smuggled prefix measurably changes the following response.  
**Impact:** request smuggling → request hijack / cache poisoning. Stop at the benign desync signal.
