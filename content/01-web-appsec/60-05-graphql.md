<!-- status: done -->
## WEB-IAM-05 · GraphQL API Vulnerabilities {#web-iam-05}


> **Level** Advanced · **Prereqs** [Access control](#web-iam-03) · **Goal** abuse introspection, resolver authz and batching.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/graphql)  
> **🔧 Payload bank** [GraphQL Security](#web-hunt-58)

### At a glance
**Definition:** GraphQL is a query language where clients request exactly the data they want from a single endpoint. Its flexibility introduces overexposed schemas, missing access control, and batching abuse.
**Think of it like:** a buffet that hands every guest a menu listing the entire kitchen layout and recipes (introspection), and lets you order a hundred dishes at once to slip past "one plate per guest".
**Maps to:** the menu listing the kitchen = introspection exposing the schema · no plate check = missing object-level authorization in resolvers.
**Placement:** OWASP **2025 A01 / API Security Top 10** · **CWE-639 / CWE-284**

### How it works
**Common issues:** introspection left on (the whole schema — types, queries, mutations — is readable); broken object/field-level access control (query other users' objects by id — IDOR-style); batching/alias abuse (many operations in one request to bypass rate limits or overload); injection reaching resolver backends (SQLi, etc.).

### Impact
Discover hidden data and operations, access data without authorization, bypass rate limits, cause denial of service.

### Where to look
`/graphql` or `/api` endpoints.

### How to find it
Find the endpoint; run an introspection query (`__schema`) to dump the schema; probe queries/mutations for missing authorization; alias/batch many operations in one request to beat limits.

### Exploitation SOP
1. **Introspection dump:** `query{__schema{types{name fields{name}}}}` reveals every type, query and mutation. If introspection is off, try **field suggestions** (error messages that guess field names) or Clairvoyance.
2. **Object/field-level authz (GraphQL IDOR):** fetch another user's object through a resolver that only checks authentication — `query{user(id:2){email}}`.
3. **Batching / alias abuse:** many operations in one request beat rate limits (brute-force a login or 2FA code by aliasing the same mutation) — `{a:login(pw:"0000"){ok} b:login(pw:"0001"){ok} …}`.
4. **DoS:** deeply nested recursive queries exhaust the server.
5. **Mutations:** state-changing mutations missing authorization, and injection reaching the resolver backend (SQLi, etc.).

**Send introspection with curl [PayloadsAllTheThings].**
```bash
# confirm it's GraphQL
curl -s -X POST https://TARGET/graphql -H 'Content-Type: application/json' --data '{"query":"{__typename}"}'
# dump the schema
curl -s -X POST https://TARGET/graphql -H 'Content-Type: application/json' \
  --data '{"query":"{__schema{types{name fields{name}}}}"}' | jq .
```

**Finding & abusing the endpoint [PayloadsAllTheThings].**
- **Locate the API:** probe common paths — `/graphql`, `/graphiql`, `/v1/graphql`, `/api/graphql`, `/graphql.php`, `/graphql/console`; a `query{__typename}` that returns `{"data":{"__typename":"Query"}}` confirms GraphQL.
- **Introspection off?** use **field suggestions** (the "Did you mean …" errors) or **Clairvoyance** to rebuild the schema; map paths to a target type before querying.
- **GraphQL CSRF** — if the endpoint accepts `application/x-www-form-urlencoded` or a GET query, a cross-site form/`<img>` can run an authenticated mutation (no `state`/token).
- **Injection through resolvers** — `{"search":"' OR 1=1--"}` and NoSQL operator objects pass straight into the backend when the resolver concatenates; treat every argument as an injection sink.

### Vulnerable vs secure code
```text
❌ resolver returns an object by id with no owner/role check; introspection on in prod
✅ authorize every resolver at object & field level; disable introspection in prod; depth/complexity + cost limits
```

### Prevention
Disable introspection in production; enforce object- and field-level **authorization in every resolver**; limit query depth/complexity and batching; rate-limit by cost; validate input that feeds backends.

### Tools, commands & labs
**InQL** (Burp), **GraphQL Voyager** (schema graph), **Clairvoyance** (recover a schema when introspection is off), **graphql-cop**, **BatchQL**; GraphiQL/Altair clients. PortSwigger GraphQL labs.

### Interview Q&A
**Q: What are the main GraphQL risks?** "Introspection left on leaks the full schema; missing object-level authorization in resolvers is a GraphQL IDOR; batching and aliasing bypass rate limits; and injection can reach the resolver's backend. The fixes are disabling introspection in production, authorization in every resolver, depth and complexity limits, and cost-based rate limiting."

### Revision box
- GraphQL risks: introspection on · missing resolver authz (IDOR) · batching/alias abuse · backend injection.
- Fix: **disable introspection (prod) + resolver authz + depth/complexity limits + rate limiting**.

☐ Introspection enabled? ☐ Object-level authz missing? ☐ Batching/aliasing bypasses limits? ☐ Input validated to the backend?

### Common mistakes & conflicts
- Treating authentication at the endpoint as enough — each resolver needs object-level authz.
- Leaving introspection on in production.

### Related topics
[WEB-IAM-03 · Access control & IDOR](#web-iam-03) · [WEB-LOG-02 · Race Conditions](#web-log-02) (batching) · [WEB-INJ-01 · SQL Injection](#web-inj-01)

### Sources
Web_Security_Complete_Reference.docx (ch.24) · Web_Security_SUPER_Study_Note.md (§21) · AppSec_SUPER_Study_Note.md (§18 #21) · Web_Security_Cheat_Sheet.md (#21) · [PayloadsAllTheThings] *GraphQL Injection* (endpoint discovery, field-suggestion/Clairvoyance, GraphQL CSRF, resolver injection)
