<!-- status: done -->
## WEB-API-03 · BOLA & BFLA — object & function authorization {#web-api-03}

> <span class="tag">`[API]`</span> · The two authorization bugs that dominate real API findings: **BOLA** (API1, *which object* you can reach) and **BFLA** (API5, *which function* you can call). You need **two accounts** to prove either.

### BOLA — Broken Object Level Authorization (API1)
- **One-liner:** authenticated, but the API never checks the object you request is yours — the API-world name for [IDOR](#web-iam-03).
- **Mechanism:** the endpoint takes an object ID (`/api/orders/1001`) and returns it without an ownership check.
- **Confirm (Burp/lab):** with account A, capture a request for A's object; replay it with **B's token** (Autorize does this automatically across the whole API). If B gets A's data, it's BOLA. Test numeric IDs *and* UUIDs (UUIDs are harder to guess, not safe — look for leaks in other responses).
- **Impact + example:** mass data exposure by iterating IDs; the single most-reported API bug.
- **Fix + trade-off:** enforce an object-level ownership check on **every** object access, server-side; never trust a client-supplied ID as proof of access.

### BFLA — Broken Function Level Authorization (API5)
- **One-liner:** a normal user can invoke privileged functions because the endpoint doesn't check the role.
- **Mechanism:** authorization lives in the UI, not the API; admin routes and destructive methods aren't role-gated.
- **Confirm (Burp/lab):** as a low-priv user, hit admin endpoints (`/api/admin/...`) and **swap the HTTP method** (`GET`→`PUT`/`DELETE`/`PATCH`) on normal endpoints. Autorize flags where a standard user gets through.
- **Impact + example:** unauthorised admin actions — `DELETE /api/users/123` as a non-admin.
- **Fix + trade-off:** server-side role/permission check on every function and method, deny-by-default; don't rely on the client only calling "allowed" endpoints.

> **Method:** map every endpoint first ([API recon](#web-api-02)), then run **both** with two accounts and Autorize. These two alone find more than the rest of the API Top 10 combined.

**Related:** [Access control / IDOR](#web-iam-03) · [IDOR 30-minute playbook](#web-bb-04) · [OWASP API Top 10](#web-api-01).
