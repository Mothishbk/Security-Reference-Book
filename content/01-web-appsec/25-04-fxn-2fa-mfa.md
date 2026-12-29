<!-- status: done -->
## WEB-FXN-04 · 2FA / MFA {#web-fxn-04}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-01](#web-iam-01) · **🔧 Payload bank** [→30](#web-hunt-30) · [→31](#web-hunt-31) · **Checks** 11 (5×P1, 4×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · second factor — comprehensive, step-by-step. Benign proof only, on your own account(s). Tooling: Burp (Proxy/Repeater/Intruder/Turbo Intruder), an authenticator app, your collector.

### Checks (priority order)

#### 🔴 **P1** Reach post-2FA state without a code
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** login has a password step then a 2FA step.

1. Complete the password step; in Burp, compare the token/cookie issued there with the one issued after a correct OTP — if identical, the "2FA" is cosmetic.
2. Replay the pre-2FA token against an authed endpoint (/api/me).
3. Intercept the OTP-verify response and flip its success tell; forward.
4. Try direct navigation to /dashboard / an authed API right after the password step, skipping the OTP page.

~~~~text
PAYLOAD: reuse pre-2FA token · {"otp_verified":false → true} · browse to /dashboard
~~~~

**Confirm:** the session reaches authed state with no valid code.  
**Escalate:** 2FA bypass → ATO.

#### 🔴 **P1** Brute / default / null / reusable OTP
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a short numeric OTP is checked at verify.

1. Request an OTP for your account; send verify to Intruder and fire ~100 guesses to test throttling.
2. If unthrottled, brute 000000–999999 (ffuf/Turbo Intruder). Also try defaults, empty, null, and array forms, and omit the field.
3. Check whether "resend code" resets the attempt counter (loop resend→retry).
4. Inspect the send/verify responses and JS for a leaked code; test reusing the email-verify code here.

~~~~text
PAYLOAD: otp=000000 · otp[]=1 · {"otp":null} · omit otp · resend→retry loop · 000000/123456
~~~~

**Confirm:** 2FA passes with a guessed/empty/leaked/reused code.  
**Escalate:** ATO.

#### 🔴 **P1** Disable 2FA without re-auth (CVE-2025-8850 class)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** 2FA-management settings should require a current code/password.

1. In Repeater, POST the disable-2FA endpoint with no OTP/password in the body.
2. Try regenerating backup codes without supplying an OTP.
3. Forge/reuse the remember-device cookie to reach settings without re-prompting.

~~~~text
PAYLOAD: POST /2fa/disable {} (no otp/password) · regenerate backups with no OTP
~~~~

**Confirm:** 2FA is disabled / recovery changed without re-auth.  
**Escalate:** 2FA stripped → ATO.

#### 🔴 **P1** Set attacker TOTP on victim during enroll (IDOR)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the enroll/verify call carries a user id.

1. Start 2FA enrollment on your account and capture the enroll request.
2. In Repeater, swap the user_id to the victim and set a secret you control.
3. Generate codes from your secret and verify against the victim to confirm the binding.

~~~~text
PAYLOAD: POST /2fa/enroll {"user_id":<VICTIM>,"secret":"<ATTACKER_SEED>"}
~~~~

**Confirm:** your TOTP secret is bound to the victim.

#### 🔴 **P1** Backup-code brute / reuse
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** backup/recovery codes exist.

1. In Intruder, brute the backup-code space if the endpoint is unthrottled.
2. Reuse a spent backup code; run Sequencer on a generated set to gauge entropy.

~~~~text
PAYLOAD: ffuf backup codes · replay a used backup code
~~~~

**Confirm:** a backup code is brute-forced or reused.  
**Escalate:** 2FA bypass.

#### 🟠 **P2** Response / flag forge on verify
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the client trusts the verify response to flip auth state.

1. Submit a wrong OTP; intercept the response in Burp.
2. Flip the success/role tell (or swap in a success body), then forward.
3. Make the next authed call — it must return data, not just advance the UI.

~~~~text
PAYLOAD: "verified":false → true · 400 → 200
~~~~

**Confirm:** the server honours the flipped verify.

#### 🟠 **P2** Remember-device forge / non-expiry
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a "trust this device" cookie exists.

1. Decode the remember-device token (base64/JWT); look for a user id or predictable structure.
2. Forge it for a second account / replay a stale one on a fresh session.
3. Confirm the OTP prompt is skipped.

~~~~text
PAYLOAD: decode the trust cookie → forge it for user2
~~~~

**Confirm:** a forged/stale device token skips 2FA.  
**Escalate:** persistent 2FA bypass.

#### 🟠 **P2** Old sessions survive 2FA enable
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** enabling 2FA should re-establish sessions.

1. Hold a session from before 2FA was enabled (second browser).
2. Enable 2FA; replay the old session's authed request.

~~~~text
PAYLOAD: replay a pre-2FA-enable session cookie
~~~~

**Confirm:** a pre-2FA session stays valid.  
**Escalate:** a stolen pre-2FA session persists.

#### 🟠 **P2** 2FA not enforced on all surfaces
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** 2FA gates the web UI but maybe not the API/mobile/legacy endpoints.

1. Authenticate via the mobile/API/legacy login endpoint and check whether it demands 2FA.
2. Perform a sensitive action through that path, bypassing the web gate.

~~~~text
PAYLOAD: mobile/API login → is 2FA enforced?
~~~~

**Confirm:** an endpoint skips the 2FA requirement.  
**Escalate:** ATO via side door.

#### 🟡 **P3** Clickjacking the disable-2FA control
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the 2FA settings page is frameable.

1. Check X-Frame-Options / frame-ancestors on /settings/2fa.
2. If missing, frame it near-invisibly and overlay a decoy button over "Disable".

~~~~text
PAYLOAD: <iframe src=/settings/2fa style=opacity:.0001> + decoy
~~~~

**Confirm:** a framed click disables 2FA.  
**Escalate:** clickjack → 2FA strip → ATO.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.
