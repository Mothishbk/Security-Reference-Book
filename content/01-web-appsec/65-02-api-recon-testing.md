<!-- status: done -->
## WEB-API-02 · API recon & testing methodology {#web-api-02}

> <span class="tag">`[API]`</span> · **Goal** find the API, understand its shape, authenticate, and set up to test every endpoint. Without a UI to lead you, discovery *is* the work. Builds on [Stage 4 enumeration](#web-eh-04).

### 1 · Discover the API
- **Read the client** — the SPA's JavaScript bundles reveal base URLs, routes, and parameters (`/api/v2/...`); proxy the app through Burp and watch the XHR/fetch calls.
- **Find the spec** — look for OpenAPI/Swagger (`/swagger.json`, `/openapi.json`, `/api-docs`, `/swagger-ui`), GraphQL (`/graphql` + introspection), WSDL, Postman collections.
- **Enumerate hidden endpoints & versions** — fuzz paths with [ffuf](https://github.com/ffuf/ffuf) + an API wordlist; try **old versions** (`/v1` when prod is `/v3` — API9); [kiterunner](https://github.com/assetnote/kiterunner) is built for API route discovery.
- **Find parameters** — [Arjun](https://github.com/s0md3v/Arjun) brute-forces hidden JSON/query params.

### 2 · Import & authenticate
- Load the spec/collection into **Postman** or Burp so you have every endpoint and schema.
- Work out the auth scheme — Bearer/JWT (see [JWT](#web-iam-04)), API key, OAuth (see [OAuth](#web-iam-02)), session cookie. Get **two** accounts (you'll need them for BOLA/BFLA).

### 3 · Walk the OWASP API Top 10
Run the [Top 10](#web-api-01) against every endpoint. The high-yield order:
1. **[BOLA](#web-api-03)** — swap object IDs between your two accounts.
2. **[BFLA](#web-api-03)** — call admin endpoints / swap `GET`→`PUT`/`DELETE` as a low-priv user.
3. **[BOPLA / mass assignment](#web-api-04)** — add `"role":"admin"`-style fields; read what the response over-returns.
4. **[Resource consumption](#web-api-04)** — unthrottled/huge requests.
5. **[Improper inventory](#web-api-04)** — old/undocumented versions.

### Core tools
| Tool | For |
|---|---|
| **[Burp Suite](https://portswigger.net/burp)** + **Autorize** | proxy everything; Autorize auto-tests BOLA/BFLA across two sessions |
| **Postman** | drive endpoints from the imported spec |
| **[ffuf](https://github.com/ffuf/ffuf)** / **[kiterunner](https://github.com/assetnote/kiterunner)** | endpoint & route discovery |
| **[Arjun](https://github.com/s0md3v/Arjun)** | hidden parameter discovery |
| **[Nuclei](https://github.com/projectdiscovery/nuclei)** | templated API exposure checks |

> **Benign proof:** prove reachability with one test-account object and stop — don't pull real users' data.
