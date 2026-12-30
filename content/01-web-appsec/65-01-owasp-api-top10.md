<!-- status: done -->
## WEB-API-01 · OWASP API Security Top 10 (2023) {#web-api-01}

> <span class="tag">`[API]`</span> · The canonical framework for API testing — the spine of this part. Each risk links to where it's covered in depth. *Reference: OWASP API Security Project (see [References](#web-ref-01)).*

| # | Risk | In one line | Deep page |
|---|---|---|---|
| **API1** | Broken Object Level Authorization (**BOLA**) | swap an object ID and reach another user's object | [BOLA & BFLA](#web-api-03) · [IDOR](#web-iam-03) |
| **API2** | Broken Authentication | weak/again missing auth on tokens, keys, login, reset | [Authentication](#web-iam-01) · [JWT](#web-iam-04) |
| **API3** | Broken Object Property Level Authorization (**BOPLA**) | set hidden fields (mass assignment) / read over-returned fields | [API data & inventory](#web-api-04) |
| **API4** | Unrestricted Resource Consumption | no rate/size limits → brute-force, DoS, cloud bill | [API data & inventory](#web-api-04) |
| **API5** | Broken Function Level Authorization (**BFLA**) | a normal user calls admin functions / swaps HTTP method | [BOLA & BFLA](#web-api-03) |
| **API6** | Unrestricted Access to Sensitive Business Flows | automate a flow the business assumed was manual (checkout, signup) | [Business logic](#web-log-01) |
| **API7** | Server-Side Request Forgery | the API fetches a URL you control | [SSRF](#web-srv-02) |
| **API8** | Security Misconfiguration | debug on, verbose errors, missing headers, open CORS | [Information disclosure](#web-srv-08) · [CORS](#web-cli-04) |
| **API9** | Improper Inventory Management | forgotten `/v1`, staging, undocumented endpoints | [API data & inventory](#web-api-04) |
| **API10** | Unsafe Consumption of APIs | you trust a third-party API's data/redirects blindly | [API data & inventory](#web-api-04) |

> **Also test:** [GraphQL](#web-iam-05) has its own failure modes (introspection, per-field authz, batching) that cut across several of the above.

**How to use:** run the [API testing methodology](#web-api-02) to map the API, then walk this Top 10 against it — BOLA (API1) and BFLA (API5) first, because they're the most common and highest-impact.
