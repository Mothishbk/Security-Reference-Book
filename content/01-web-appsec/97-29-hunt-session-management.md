<!-- status: done -->
## WEB-HUNT-29 · Session Management {#web-hunt-29}

> **Source — OWASP-Hunting v1.0.2** · repo category `Session-Management` · group *Auth*. Imported verbatim: description, attack vectors, testing approach and **all payload files** (payloads unmodified). [OWASP-Hunting]
>
> **SRB topic:** [WEB-IAM-01 · Authentication](#web-iam-01)

### In plain English [SRB]
Weak session handling — predictable or non-rotated tokens, missing invalidation, fixation, insecure cookie flags — lets sessions be hijacked or fixed.

### Description
Session management binds browser state and tokens to an authenticated identity over time. Testing must cover rotation, expiry, logout, recovery, privilege changes and refresh-token reuse rather than only token shape.

### Common Attack Vectors
- Session fixation across authentication and step-up
- Logout and global revocation
- Idle versus absolute expiry
- Refresh-token rotation and reuse
- Concurrent sessions and device removal
- Cookie scope, duplicate names and transport precedence
- Recovery, password change and privilege transitions

### Testing Approach
Use two browser profiles and locally issued test sessions. Capture token identifiers privately and compare rotation without committing real values. The payload file contains placeholders, endpoint templates and sequences; it is not a password list. Use the fixture clock to test expiry instead of waiting or generating traffic.

Verify authorization through a fresh server request after every lifecycle event. Browser back navigation and cached content do not prove a revoked server session still works. Immediate access-token invalidation is deployment-dependent: document the promised revocation policy and distinguish short-lived stateless access tokens from server sessions and refresh tokens. Treat cookie flags as controls whose actual consequences need browser validation.

### References
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP OAuth2 Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html)

### Payload files — imported verbatim [OWASP-Hunting]

<details class="payloads"><summary><code>session-management-payloads.txt</code> — 60 lines [OWASP-Hunting]</summary>

~~~~text
# Session Management Payloads
# Shell examples use BASE_URL, SESSION_A, SESSION_B and locally issued fixture values.

# Fixation / pre-authentication token reuse
Cookie: session_lab=LAB_PREAUTH_SESSION
Cookie: session_lab=LAB_SESSION_BEFORE_STEP_UP
Cookie: session_lab=LAB_SESSION_BEFORE_LOGIN

# Revocation and expiry variants
Cookie: session_lab=LAB_LOGGED_OUT_SESSION
Cookie: session_lab=LAB_GLOBAL_REVOKED_SESSION
Cookie: session_lab=LAB_REMOVED_DEVICE_SESSION
Cookie: session_lab=LAB_PASSWORD_RESET_SESSION
Cookie: session_lab=LAB_PASSWORD_CHANGED_SESSION
Cookie: session_lab=LAB_IDLE_EXPIRED_SESSION
Cookie: session_lab=LAB_ABSOLUTE_EXPIRED_SESSION

# Logout followed by reuse of the same session
curl -sS -X POST "$BASE_URL/api/session-lab/logout" -H "Cookie: session_lab=$SESSION_A"
curl -sS "$BASE_URL/api/session-lab/whoami" -H "Cookie: session_lab=$SESSION_A"

# Global revocation followed by another controlled browser session
curl -sS -X POST "$BASE_URL/api/session-lab/logout-all" -H "Cookie: session_lab=$SESSION_A"
curl -sS "$BASE_URL/api/session-lab/whoami" -H "Cookie: session_lab=$SESSION_B"

# Refresh rotation / revocation bodies
{"refreshToken":"LAB_REFRESH_TOKEN_BEFORE_ROTATION","deviceId":"session-device-a"}
{"refreshToken":"LAB_REFRESH_TOKEN_AFTER_LOGOUT","deviceId":"session-device-a"}
{"refreshToken":"LAB_REFRESH_TOKEN_DEVICE_A","deviceId":"session-device-b"}
{"refreshToken":"LAB_ALREADY_CONSUMED_REFRESH_TOKEN","deviceId":"session-device-a"}
{"refreshToken":"LAB_GLOBAL_REVOKED_REFRESH_TOKEN","deviceId":"session-device-b"}

# Refresh reuse sequence for a rotation-enforcing fixture; submit twice unchanged
curl -sS "$BASE_URL/api/session-lab/refresh" -H 'Content-Type: application/json' --data '{"refreshToken":"LAB_ROTATION_R1","deviceId":"session-device-a"}'

# Device removal and stale session replay
curl -sS -X DELETE "$BASE_URL/api/session-lab/devices/session-device-b" -H "Cookie: session_lab=$SESSION_A"
curl -sS "$BASE_URL/api/session-lab/preferences" -H "Cookie: session_lab=$SESSION_B"

# Duplicate-cookie ordering
Cookie: session_lab=LAB_SESSION_A; session_lab=LAB_INVALID_SESSION
Cookie: session_lab=LAB_INVALID_SESSION; session_lab=LAB_SESSION_A

# Cookie / bearer identity disagreement
curl -sS "$BASE_URL/api/session-lab/whoami" -H "Cookie: session_lab=$SESSION_A" -H 'Authorization: Bearer LAB_USER_B_ACCESS_TOKEN'

# URL / form / JSON token transport
/api/session-lab/whoami?session_lab=LAB_QUERY_SESSION
session_lab=LAB_BODY_SESSION&displayName=session-body-marker
{"session_lab":"LAB_JSON_SESSION","displayName":"session-json-marker"}

# Revoked-session write control
curl -sS -X PATCH "$BASE_URL/api/session-lab/preferences" -H 'Cookie: session_lab=LAB_REVOKED_WRITE_SESSION' -H 'Content-Type: application/json' --data '{"displayName":"session-revocation-marker","theme":"light"}'

# Local HTTPS cookie-scope response fixtures
Set-Cookie: __Host-session_lab=LAB_HOST_SESSION; Path=/; Secure; HttpOnly; SameSite=Lax
Set-Cookie: session_lab=LAB_PARENT_DOMAIN_SESSION; Domain=example.test; Path=/; Secure; HttpOnly; SameSite=Lax

# Authorization after removing a lab user's role
curl -sS "$BASE_URL/api/session-lab/admin/read-only-summary" -H 'Cookie: session_lab=LAB_SESSION_BEFORE_ROLE_REMOVAL'
~~~~

</details>

### Sources
OWASP-Hunting v1.0.2 — repo category `Session-Management` (README + session-management-payloads.txt), MIT-licensed. Cross-ref: WEB-IAM-01 · Authentication.
