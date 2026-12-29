<!-- status: done -->
## WEB-HUNT-58 · GraphQL Security {#web-hunt-58}

> **Source — OWASP-Hunting v1.0.2** · repo category `GraphQL-Security` · group *Browser & protocol*. Imported verbatim: description, attack vectors, testing approach and **all payload files** (payloads unmodified). [OWASP-Hunting]
>
> **SRB topic:** [WEB-IAM-05 · GraphQL](#web-iam-05)

### In plain English [SRB]
Flexible single-endpoint APIs expose introspection, missing per-resolver authorization (GraphQL IDOR), and batching/alias abuse of limits.

### Description
GraphQL endpoints expose resolver, field and subscription boundaries that require authorization independently of schema discovery and HTTP routing. Query batching, aliases and nested relationships can exercise different authorization paths.

### Common Attack Vectors
- Root, nested and node resolver authorization
- Field-level reads and input-object mass assignment
- Aliases and JSON array batching
- Persisted-query enforcement
- Query depth and cost limits
- Subscription ownership and session invalidation
- GET versus POST transport handling

### Testing Approach
Use a small lab schema with User, Project and Document types and two owned accounts in separate tenants. Adapt field names to the actual schema; unknown-field errors are not vulnerabilities. Introspection may be intentionally enabled. Compare access to the same object through root, node and nested resolvers, including mixed authorized/unauthorized results in one query.

Keep batching to two operations and depth tests to the small examples provided. Cost tests should use configured lab limits rather than large resource-exhaustion queries. For subscriptions, verify actual messages and post-logout authorization, not just connection establishment. A persisted-query deployment may intentionally support arbitrary query registration; assess its documented mode.

### References
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [GraphQL Specification](https://spec.graphql.org/)
- [GraphQL over HTTP](https://graphql.github.io/graphql-over-http/draft/)

### Payload files — imported verbatim [OWASP-Hunting]

<details class="payloads"><summary><code>graphql-security-payloads.txt</code> — 66 lines [OWASP-Hunting]</summary>

~~~~text
# GraphQL Security Payloads
# JSON request bodies for a lab schema. Replace field/type names and owned fixture IDs to match the schema.

{"query":"query SchemaControl { __schema { queryType { name } mutationType { name } subscriptionType { name } } }"}
{"query":"query UserTypeControl { __type(name: \"User\") { name fields { name } } }"}

# Root resolver authorization
{"query":"query OwnDocument { document(id: \"gql-doc-a\") { id title } }"}
{"query":"query OtherDocument { document(id: \"gql-doc-b\") { id title } }"}
{"query":"query NodeBoundary { node(id: \"LAB_GLOBAL_DOCUMENT_B_ID\") { ... on Document { id title } } }"}

# Nested and field-level reads: compare with the direct resolver policy
{"query":"query NestedDocument { project(id: \"gql-project-b\") { id documents { id title } } }"}
{"query":"query RestrictedUserFields { user(id: \"gql-user-b\") { id email internalNotes } }"}
{"query":"query TenantBoundary { tenant(id: \"gql-tenant-b\") { projects { id name } } }"}

# Aliases: each resolver invocation must authorize independently
{"query":"query AliasBoundary { own: document(id: \"gql-doc-a\") { id title } other: document(id: \"gql-doc-b\") { id title } }"}
{"query":"query RepeatResolver { first: document(id: \"gql-doc-a\") { id } second: document(id: \"gql-doc-a\") { id } }"}

# Two-operation JSON batches; servers may legitimately reject batching entirely
[{"query":"query BatchOwn { document(id: \"gql-doc-a\") { id } }"},{"query":"query BatchOther { document(id: \"gql-doc-b\") { id } }"}]

# Mutation ownership and protected input properties; use reversible test objects
{"query":"mutation RenameOther { updateDocument(id: \"gql-doc-b\", input: {title: \"gql-boundary-marker\"}) { id title } }"}
{"query":"mutation ProtectedRole { updateProfile(input: {displayName: \"gql-role-marker\", role: ADMIN}) { id role } }"}
{"query":"mutation ProtectedTenant { updateDocument(id: \"gql-doc-a\", input: {tenantId: \"gql-tenant-b\"}) { id tenantId } }"}
{"query":"mutation ReadOnlyFlag { updateProfile(input: {emailVerified: true}) { id emailVerified } }"}

# Variable-based access and type validation
{"query":"query VariableBoundary($id: ID!) { document(id: $id) { id title } }","variables":{"id":"gql-doc-b"}}
{"query":"query VariableType($id: ID!) { document(id: $id) { id } }","variables":{"id":["gql-doc-a","gql-doc-b"]}}

# Multiple named operations: selected operation must match authorization and policy checks
{"query":"query PublicOperation { __typename } query PrivateOperation { document(id: \"gql-doc-b\") { id title } }","operationName":"PrivateOperation"}
{"query":"query NamedA { __typename } query NamedB { __typename }"}

# Persisted-query negative controls: hash is intentionally not the hash of the submitted query
{"query":"query PersistedMismatch { __typename }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"1111111111111111111111111111111111111111111111111111111111111111"}}}
{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"2222222222222222222222222222222222222222222222222222222222222222"}}}
{"query":"query UnregisteredOperation { document(id: \"gql-doc-a\") { id } }","operationName":"UnregisteredOperation"}

# Bounded depth / cost controls: run only against a configured local fixture
{"query":"query SmallDepthProbe { user(id: \"gql-user-a\") { manager { manager { id } } } }"}
{"query":"query SmallPageProbe { documents(first: 2) { edges { node { id title } } } }"}
{"query":"query NegativePageProbe { documents(first: -1) { edges { node { id } } } }"}

# graphql-transport-ws subscribe messages after a valid connection_init / connection_ack exchange
{"id":"gql-sub-own","type":"subscribe","payload":{"query":"subscription OwnUpdates { documentUpdated(id: \"gql-doc-a\") { id title } }"}}
{"id":"gql-sub-other","type":"subscribe","payload":{"query":"subscription OtherUpdates { documentUpdated(id: \"gql-doc-b\") { id title } }"}}

# GET transport negative control: URL-encoded mutation query, for endpoints supporting GET queries
/graphql?query=mutation%20GetMutationProbe%20%7B%20updateProfile(input%3A%20%7BdisplayName%3A%20%22gql-get-marker%22%7D)%20%7B%20id%20%7D%20%7D

# Validation edge cases: use against a lab schema with the Document type and resolver shown above
# Circular fragment spreads should fail GraphQL validation before resolver execution.
{"query":"query FragmentCycle { document(id: \"gql-doc-a\") { ...CycleA } } fragment CycleA on Document { ...CycleB } fragment CycleB on Document { ...CycleA }"}

# Conflicting fields with the same response key but different arguments should be rejected.
{"query":"query ConflictingAliasArguments { first: document(id: \"gql-doc-a\") { id } first: document(id: \"gql-doc-b\") { id } }"}

# Directive arguments are Boolean; a string literal must fail validation/coercion.
{"query":"query DirectiveTypeMismatch { document(id: \"gql-doc-a\") { id @include(if: \"true\") } }"}

# Unknown operationName should fail when selecting from a multi-operation request.
{"query":"query PublicControl { __typename } query PrivateControl { document(id: \"gql-doc-a\") { id } }","operationName":"MissingOperation"}
~~~~

</details>

### Sources
OWASP-Hunting v1.0.2 — repo category `GraphQL-Security` (README + graphql-security-payloads.txt), MIT-licensed. Cross-ref: WEB-IAM-05 · GraphQL.
