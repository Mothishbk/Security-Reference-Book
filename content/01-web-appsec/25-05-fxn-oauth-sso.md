<!-- status: done -->
## WEB-FXN-05 · OAuth / SSO / social login {#web-fxn-05}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-02](#web-iam-02) · **🔧 Payload bank** [→27](#web-hunt-27) · [→28](#web-hunt-28) · **Checks** 10 (4×P1, 4×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · delegated auth — comprehensive, step-by-step. Benign proof only, on your own accounts + your own OAuth client/IdP app where possible. Tooling: Burp (Proxy/Repeater), your collector, a second IdP account.

### Checks (priority order)

#### 🔴 **P1** redirect_uri validation bypass (authorization-code theft)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the authorize request carries a redirect_uri the server is supposed to allow-list.

1. Capture the /authorize?...&redirect_uri=... request in Burp.
2. In Repeater, mutate only the redirect_uri one trick at a time and watch whether the IdP still issues the code to the changed host.
3. Try: a path suffix/subpath, an @evil.com userinfo trick, a trailing-dot/added-subdomain lookalike, ../ traversal within the trusted path, and double-encoding of separators.
4. If strict, chain an open redirect on an allow-listed host that forwards the code to you.
5. Catch the code on your host, then exchange it at the token endpoint (or just prove it arrived).

~~~~text
PAYLOAD: redirect_uri=https://target.com.evil.com/cb · ...@evil.com · .../callback/../../evil · %252e%252e · ...&redirect_uri=ALLOWED/redirect?next=//evil.com
~~~~

**Confirm:** the authorization code lands on a host you control.  
**Escalate:** code theft → ATO.

#### 🔴 **P1** Missing / unvalidated state (OAuth CSRF / forced linking)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the authorize/callback has no state, or it isn't tied to the user's session.

1. Run a normal flow and check whether a state param exists and changes per request.
2. In Repeater, drop state (or fix it to a constant) and see if the callback still completes.
3. Start a flow with YOUR social identity, capture the callback URL (with your code), and deliver it to a logged-in victim (link/auto-nav) so their account links to your identity.

~~~~text
PAYLOAD: remove &state=... · replay a captured /authorize callback in the victim's browser
~~~~

**Confirm:** the flow completes with no session-bound state, linking/logging as intended.  
**Escalate:** account linking → ATO (see chains #265943/#170552).

#### 🔴 **P1** Email-trust / unverified IdP email (pre-ATO)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the app matches/merges accounts by the IdP's email claim.

1. At an IdP that lets you set an arbitrary, unverified email, set your profile email to the victim's.
2. "Sign in with …" to the target app with that identity.
3. Check whether you land in the victim's app account (or a new one that merges on their next login).

~~~~text
PAYLOAD: IdP profile email = victim@x.com (unverified) → "Sign in with …"
~~~~

**Confirm:** you land in the victim's app account.  
**Escalate:** full ATO (see chains #1074047/#922456).

#### 🔴 **P1** Account-linking takeover
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** linking a social login to an existing account only checks the email.

1. From your session, start "link Google/…" and in the request set the linked identity's email to the victim's.
2. Or pre-create a local account on the victim's email and let their later SSO merge into it.
3. Confirm your IdP now opens the victim's account.

~~~~text
PAYLOAD: link social {email:victim@x.com} to your session
~~~~

**Confirm:** your IdP identity authenticates the victim's account.  
**Escalate:** ATO.

#### 🟠 **P2** Code / token reuse & leakage
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** codes/tokens ride in URLs or aren't single-use.

1. Check whether code/access_token appears in Referer, browser history, or server logs.
2. Exchange one code twice at the token endpoint (should fail on reuse); try an expired code.
3. Test cross-client reuse: present a token issued for client A to client B.
4. Request response_type=code id_token to force a token into the URL fragment and see if it leaks.

~~~~text
PAYLOAD: replay ?code=... twice · cross-client token · response_type=code id_token
~~~~

**Confirm:** a code/token is reusable or leaks off-path.

#### 🟠 **P2** id_token / JWT validation gaps
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the relying party consumes an id_token/JWT from the IdP.

1. Decode the id_token (Burp JWT editor); test alg:none and a stripped signature.
2. Check whether aud, iss, and exp are validated — present a token with the wrong aud/iss or an expired one.
3. Present a valid token minted for a DIFFERENT client; see if it's accepted.
4. If signature isn't verified, forge sub/email claims (see the JWT bug-library page).

~~~~text
PAYLOAD: {"alg":"none"} id_token · wrong aud/iss · expired exp · foreign-client token
~~~~

**Confirm:** a tampered/foreign/expired id_token is accepted.  
**Escalate:** ATO / privesc.

#### 🟠 **P2** Scope / consent escalation
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** scopes are requested in the authorize URL.

1. Add extra/privileged scopes to scope= and complete consent.
2. Tamper the granted-scope value in the callback/token response if the app trusts client-sent scope.
3. Exercise an API that needs the extra scope to prove you actually got it.

~~~~text
PAYLOAD: scope=openid email admin · tamper returned scope in the callback
~~~~

**Confirm:** you obtain and can use scope you weren't granted.  
**Escalate:** privilege escalation.

#### 🟠 **P2** Open redirect inside the OAuth flow
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a next/return param rides the authorize/callback.

1. Point an allow-listed-host redirect at your domain so the trusted hop forwards the code.
2. Vary the redirect shape — double-slash, backslash tricks, @-host, and URL-encoding — to bypass naive checks.

~~~~text
PAYLOAD: ...&redirect_uri=ALLOWED/redirect?next=//evil.com
~~~~

**Confirm:** the flow forwards the code off-site.

#### 🟡 **P3** Login CSRF via social
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the social-login callback is CSRF-able (no state).

1. Capture a callback URL for YOUR social identity.
2. Auto-submit/auto-navigate it in a victim browser so they're logged into your account.

~~~~text
PAYLOAD: auto-submit the captured callback in the victim's browser
~~~~

**Confirm:** forced social login into the attacker account.  
**Escalate:** login-CSRF chains.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.
