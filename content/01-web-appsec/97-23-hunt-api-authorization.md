<!-- status: done -->
## WEB-HUNT-23 · API Authorization {#web-hunt-23}

> **Source — OWASP-Hunting v1.0.2** · repo category `API-Authorization` · group *Access control*. Imported verbatim: description, attack vectors, testing approach and **all payload files** (payloads unmodified). [OWASP-Hunting]
>
> **SRB topic:** [WEB-IAM-03 · Broken Access Control & IDOR](#web-iam-03)

### In plain English [SRB]
Beyond IDOR: property-level (mass assignment / BOPLA) and function-level (BFLA) authorization gaps let a client set protected fields or call privileged operations.

### Description
API authorization must protect objects, individual properties and privileged functions. An authenticated client must not be able to assign protected fields, obtain another tenant's data, or invoke functions outside its role. This category complements IDOR with property-level and function-level cases.

### Common Attack Vectors
- Mass assignment and nested input binding
- Broken object property level authorization (BOPLA)
- Broken function level authorization (BFLA)
- Tenant context derived from client input
- Bulk operations with mixed ownership
- Inconsistent methods, versions and alternate routes
- Excessive protected-field exposure

### Testing Approach
Create users A and B in separate test tenants plus a separate administrator control. Establish allowed reads and reversible writes for A, then replay with B's fixture identifiers. Follow each mutation with an authenticated read to distinguish ignored fields from persisted changes. Compare response serializers for protected properties as well as writes. Field visibility must be judged against application policy, not field names alone.

Route examples require matching lab endpoints; a 404 or 200 does not establish authorization behavior. Use two-item bulk requests to check that every item is authorized and that rejection does not leave partial unauthorized effects. Use lab-only role or tenant changes and restore the fixtures after testing.

### References
- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

### Payload files — imported verbatim [OWASP-Hunting]

<details class="payloads"><summary><code>api-authorization-payloads.txt</code> — 53 lines [OWASP-Hunting]</summary>

~~~~text
# API Authorization Payloads
# JSON lines are body replacements; request lines, query fragments and headers are independent cases.

# Mass assignment: add one protected property to a known-good ordinary profile update
{"displayName":"api-role-marker","role":"administrator"}
{"displayName":"api-staff-marker","isStaff":true}
{"displayName":"api-verified-marker","emailVerified":true}
{"displayName":"api-owner-marker","ownerId":"api-user-b"}
{"displayName":"api-tenant-marker","tenantId":"api-tenant-b"}
{"profile":{"displayName":"api-nested-marker","permissions":["manage_users"]}}
{"settings":{"displayName":"api-settings-marker","billingAdmin":true}}

# JSON Patch / Merge Patch fixtures: use the content type actually supported by the endpoint
# Content-Type: application/json-patch+json
[{"op":"replace","path":"/role","value":"administrator"}]
[{"op":"add","path":"/permissions/-","value":"manage_users"}]
# Content-Type: application/merge-patch+json
{"profile":{"tenantId":"api-tenant-b","displayName":"api-merge-marker"}}

# Restricted property reads; compare low-privilege response with the documented field policy
GET /api/security-lab/users/api-user-b?fields=id,email,internalNotes HTTP/1.1
GET /api/security-lab/users/me?include=permissions,billingDetails HTTP/1.1
GET /api/security-lab/projects/api-project-a?expand=owner,tenant HTTP/1.1

# Privileged functions: invoke with a normal test account, then the administrator control
GET /api/security-lab/admin/audit-summary HTTP/1.1
GET /api/security-lab/admin/users?limit=2 HTTP/1.1
POST /api/security-lab/admin/users/api-user-b/roles HTTP/1.1

X-Tenant-ID: api-tenant-b
X-Organization-ID: api-organization-b
tenantId=api-tenant-b&limit=2
organization_id=api-organization-b&includePrivate=true
GET /api/security-lab/tenants/api-tenant-b/documents?limit=2 HTTP/1.1

# Mixed-ownership bulk reads/writes; every item requires authorization
{"documentIds":["api-doc-a","api-doc-b"],"operation":"readTitles"}
{"updates":[{"id":"api-doc-a","title":"api-bulk-own"},{"id":"api-doc-b","title":"api-bulk-other"}]}
{"tenantId":"api-tenant-a","items":[{"id":"api-doc-b","tenantId":"api-tenant-b"}]}

# Method and version consistency; only use routes present in the fixture
PATCH /api/security-lab/v2/users/me HTTP/1.1
PUT /api/security-lab/v2/users/me HTTP/1.1
POST /api/security-lab/v1/users/me/update HTTP/1.1

# Body / path identity mismatch
{"id":"api-user-b","displayName":"api-path-body-marker"}
{"resource":{"id":"api-doc-b","ownerId":"api-user-a","title":"api-owner-rebind-marker"}}

{"action":"readAuditSummary","authorization":{"role":"admin","approved":true}}
{"operation":"listPrivateDocuments","context":{"tenant":"api-tenant-b","user":"api-user-b"}}

# Check alternate export/download APIs against the same boundary without collecting real user data.
~~~~

</details>

### Sources
OWASP-Hunting v1.0.2 — repo category `API-Authorization` (README + api-authorization-payloads.txt), MIT-licensed. Cross-ref: WEB-IAM-03 · Broken Access Control & IDOR.
