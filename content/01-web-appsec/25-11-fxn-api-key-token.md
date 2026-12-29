<!-- status: done -->
## WEB-FXN-11 · API key / token generation {#web-fxn-11}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-04](#web-iam-04) · **🔧 Payload bank** [→55](#web-hunt-55) · [→40](#web-hunt-40) · [→23](#web-hunt-23) · **Checks** 11 (4×P1, 4×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · programmatic credentials the app issues — comprehensive, step-by-step. Benign proof only. Tooling: Burp (Proxy/Repeater/Sequencer), a JWT decoder, grep/trufflehog for leaked keys.

### Checks (priority order)

#### 🔴 **P1** IDOR on key issuance / listing
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** keys are created or listed by a user/org id.

1. As account A, capture the create-key and list-keys requests.
2. In Repeater, swap the user_id/org_id to account B and resend each.
3. If a key is minted or listed under B, use it for a single benign authed read to prove scope.

~~~~text
PAYLOAD: POST /api/keys {"user_id":<VICTIM>} · GET /api/keys?user_id=<VICTIM>
~~~~

**Confirm:** you mint or read a key scoped to another account.  
**Escalate:** key under the victim → ATO.

#### 🟠 **P2** Over-scoped / privilege-ignoring tokens
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a token is issued to you with a stated scope/role.

1. Decode the token (JWT decoder) and read its scope/role/exp.
2. Use a "read" token on a write endpoint; use a user token against an admin API.
3. Confirm the server actually honours the out-of-scope call.

~~~~text
PAYLOAD: decode scope → replay the token on a write/admin endpoint
~~~~

**Confirm:** the token exceeds its intended scope.  
**Escalate:** privilege escalation.

#### 🟠 **P2** No expiry / no revocation
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a token's lifecycle may be sloppy.

1. Decode and check for an exp; note if it's far-future or absent.
2. Log out / explicitly revoke the key, then replay it against an authed endpoint.
3. Rotate the key and check the old value is truly dead.

~~~~text
PAYLOAD: replay the token after logout / after revoke
~~~~

**Confirm:** the token never expires or survives revocation.  
**Escalate:** persistence.

#### 🟠 **P2** Key leakage & low entropy
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** keys may appear client-side or look guessable.

1. Grep JS bundles, HTML, mobile app packages, .git, and API responses for key-shaped strings.
2. Feed a batch of freshly-issued keys to Burp Sequencer to gauge entropy/structure.
3. Validate any found key with one benign API call.

~~~~text
PAYLOAD: grep -rEi "(api[_-]?key|secret|token)[\"' :=]" · Sequencer on issued keys
~~~~

**Confirm:** a live key is exposed or predictable.  
**Escalate:** direct API access.

#### 🟠 **P2** Key generation without re-auth / CSRF
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** generating/rotating a key is a sensitive action.

1. In Repeater, mint a key with no current_password and no CSRF token; confirm it works.
2. Burp → Generate CSRF PoC that mints a key, and fire it in a victim session.

~~~~text
PAYLOAD: POST /api/keys {} (no re-auth) · CSRF auto-submit form
~~~~

**Confirm:** a key is minted with no re-auth / via CSRF.  
**Escalate:** silent key theft.

#### 🟡 **P3** Scope tampering at creation (mass-assignment)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** key-create binds a request body.

1. On creation, inject scopes/permissions/expires beyond what the UI offers.
2. Re-read the created key to confirm the injected scope stuck.

~~~~text
PAYLOAD: {"name":"x","scopes":["*"],"expires":null}
~~~~

**Confirm:** an over-scoped / non-expiring key is created.  
**Escalate:** privesc / persistence.

#### 🟡 **P3** Key format = signed token (forge)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the key itself is a JWT/structured token.

1. Decode it; test alg:none and a stripped signature.
2. Crack a weak HMAC secret offline, then re-sign with elevated claims.

~~~~text
PAYLOAD: alg:none + {"scope":"admin"} · crack the HMAC secret and re-sign
~~~~

**Confirm:** a forged key is accepted.  
**Escalate:** full API forgery (see the JWT bug-library page).

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** IDOR delete / read / revoke other users' tokens · H1 #3325582 (Mozilla Pontoon)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a token management endpoint takes a numeric token id with no owner check.

1. Note your own token id, then POST /delete-token/{id}/ (or the read/rotate variant) with another id.

**Confirm:** an action succeeds against a token you don't own.  
**Impact:** revoke others' access (DoS) / token theft.

#### 🔴 **P1** API key leaked via CORS / repo / response · H1 #733017 (DoD CORS) · #3098717 (WakaTime) · #858915 (Shopify/CircleCI)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** an authed endpoint reflects Origin with credentials, or a key is echoed in responses / committed to a repo.

1. Test the key-bearing endpoint with Origin: https://evil.com + credentials:'include' and read the key cross-origin.
2. Grep JS/responses and public repos for waka_, circle-token, Bearer , api_key=.

**Confirm:** a live key is readable by an attacker.  
**Impact:** key theft → account/API takeover.

#### 🔴 **P1** Token scope exceeds the UI → admin via API · H1 #3994056 (R3 JFrog Artifactory, 91 votes)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a token granted for limited use actually authorizes admin API calls.

1. Replay the token against admin/privileged endpoints (list users, create/delete repo) with a benign marker.

**Confirm:** a privileged API call returns 200 for a low-scope token.  
**Impact:** token → full admin / supply-chain compromise.
