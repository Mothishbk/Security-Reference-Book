<!-- status: done -->
## WEB-FXN-08 · Change password {#web-fxn-08}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→25](#web-hunt-25) · [→57](#web-hunt-57) · **Checks** 11 (5×P1, 4×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · authenticated password change — comprehensive, step-by-step. Benign proof only, on two accounts you control. Tooling: Burp (Proxy/Repeater), a second browser for session tests.

### Checks (priority order)

#### 🔴 **P1** No current-password required
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the change-password form may not demand the current password.

1. In Repeater, take the change-password request and strip/blank the current_password field; send.
2. Log out and log in with the new password to prove the change actually took.
3. If it works, note that any session-hijack/CSRF/XSS now converts to permanent takeover.

~~~~text
PAYLOAD: POST /account/password {"new":"New1!"} (omit current_password)
~~~~

**Confirm:** the password changes with no current password.  
**Escalate:** session theft → permanent ATO.

#### 🔴 **P1** Change-password IDOR
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the request carries a user/account id.

1. Capture your own change-password request; swap the user_id to the victim's in Repeater.
2. Set a new password and forward; look for 200.
3. Log in to the victim account with that password to confirm.

~~~~text
PAYLOAD: POST /account/password {"user_id":<VICTIM>,"new":"New1!"}
~~~~

**Confirm:** you set another account's password.  
**Escalate:** direct ATO.

#### 🔴 **P1** CSRF on change-password
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** there's no anti-CSRF and no current-password requirement.

1. Confirm in Repeater that the change succeeds with the CSRF token dropped.
2. Burp → Generate CSRF PoC posting a known new password.
3. Load it in a victim session (second browser) and verify the password changed.

~~~~text
PAYLOAD: <form action=/account/password method=POST> new=New1!, auto-submit
~~~~

**Confirm:** CSRF changes the victim's password.  
**Escalate:** ATO.

#### 🟠 **P2** Current-password check is client-only / bypassable
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a current-password field exists but may be checked only client-side.

1. Submit a WRONG current password and see if the change still lands.
2. Send it empty, then drop the field entirely.
3. If a JS "verified" flag gates it, flip that in the request/response.

~~~~text
PAYLOAD: current_password=wrong · current_password= · drop the field
~~~~

**Confirm:** the change succeeds despite a bad/absent current password.  
**Escalate:** weak re-auth.

#### 🟠 **P2** Sessions / tokens survive the change
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** after a change, old sessions and API tokens should be revoked.

1. Hold a session in a second browser and note any API token.
2. Change the password in the first browser.
3. Replay the old session cookie and the API token — do they still authenticate?

~~~~text
PAYLOAD: replay the pre-change session cookie / API token
~~~~

**Confirm:** a pre-change session/token still works.  
**Escalate:** a stolen session persists past the "fix".

#### 🟠 **P2** Policy / weak-password bypass at change
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a password policy is enforced in the UI.

1. POST a trivial/over-long/null-byte/whitespace password straight to the API, skipping the JS.
2. Re-login with it to prove it's usable.

~~~~text
PAYLOAD: new=a · new=%00long · {"new":""} · new= + 6 spaces
~~~~

**Confirm:** a sub-policy password is accepted and logs in.  
**Escalate:** weak credentials.

#### 🟠 **P2** Response / flag forge
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the client trusts the change response.

1. Submit a change that should fail; intercept the response and flip the success tell.
2. Validate server-side: log in with the attempted new password — did it really change?

~~~~text
PAYLOAD: "success":false → true · 400 → 200
~~~~

**Confirm:** the server actually honours the change (not just the UI).  
**Escalate:** only a real server-side change counts.

#### 🟡 **P3** Password reuse / history / same-as-old
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** policy may claim to block reuse.

1. Set the new password identical to the current one, then to a recent one.
2. Note whether history/reuse controls exist (low severity hardening gap).

~~~~text
PAYLOAD: new=<same as current>
~~~~

**Confirm:** reuse controls are absent/weak.  
**Escalate:** hardening gap.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** CSRF on change-password (token not validated / no current password) → ATO · H1 #1208453 (GSA) · #7116 (IRCCloud)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the change-password POST needs no current password and the CSRF token isn't verified.

1. Confirm the request succeeds with the token dropped/forged.
2. Burp → Generate CSRF PoC setting a known password (chain the security-question change too — GSA was multistage).
3. Victim loads it → you log in with the planted password.

**Confirm:** the password changes cross-site.  
**Impact:** CSRF → ATO.

#### 🔴 **P1** No current-password required → XSS/CSRF single-request ATO
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** change-password omits the current-password check.

1. Confirm a new password is accepted with no old password.
2. Chain with any same-origin XSS or a CSRF to set a password in one request.

**Confirm:** password set without proving the old one.  
**Impact:** turns any XSS/CSRF into full ATO.
