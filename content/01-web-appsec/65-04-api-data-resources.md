<!-- status: done -->
## WEB-API-04 · API data, resources & inventory {#web-api-04}

> <span class="tag">`[API]`</span> · The rest of the OWASP API Top 10 — what the API lets you **set/read** (API3), how much you can **consume** (API4), which endpoints are **live** (API9), and what it **trusts** (API10).

### BOPLA — Broken Object Property Level Authorization (API3)
Two sides of the same bug — property-level authorization.
- **Mass assignment (input):** the API binds JSON fields you shouldn't set. Add `"isAdmin":true` / `"role":"admin"` / `"verified":true` to a write and see if it sticks. *Trick:* learn the hidden field names from the GET response, which usually over-returns.
- **Excessive data exposure (output):** the API returns the whole object and relies on the UI to hide fields — so read the raw JSON for secrets, tokens, other users' PII.
- **Fix:** allow-list exactly which properties can be set; return only the fields the client needs — never filter in the client.

### Unrestricted Resource Consumption (API4)
- **Spot:** no rate limit, no page-size cap, expensive operations repeatable.
- **Test (lab):** run many requests unthrottled in Burp Intruder; request a huge `page_size`/`limit`; per-IP-only limits fall to `X-Forwarded-For` rotation.
- **Impact:** credential stuffing, scraping, DoS, and cloud **denial-of-wallet** via autoscaling.
- **Fix:** rate limits, pagination/size caps, timeouts, and quotas on expensive calls.

### Improper Inventory Management (API9)
- **Spot:** old/undocumented versions and hosts — `/v1` when prod is `/v3`, staging/debug endpoints, routes only in old JS or Swagger.
- **Why it matters:** the old version predates the auth/validation fixes the current one has — the bug patched in v3 is still open in v1.
- **Fix:** keep a full inventory of every API and version; retire old ones; apply the same controls everywhere.

### Unsafe Consumption of APIs (API10)
- **Spot:** the app trusts data, redirects, or files from a third-party/upstream API without validating them.
- **Impact:** injection or SSRF-style issues flowing in from a trusted integration.
- **Fix:** validate and sanitise upstream API responses as untrusted input; don't blindly follow their redirects.

> **Related:** [BOLA & BFLA](#web-api-03) · [SSRF](#web-srv-02) (API7) · [Security misconfiguration / info disclosure](#web-srv-08) (API8) · [OWASP API Top 10](#web-api-01).
