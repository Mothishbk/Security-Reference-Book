<!-- status: done -->
## WEB-IAM-03 · Broken Access Control & IDOR {#web-iam-03}


> **Level** Beginner · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** find IDOR and privilege escalation with two accounts.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/access-control)  
> **🔧 Payload bank** [IDOR (Insecure Direct Object References)](#web-hunt-21) · [API Authorization](#web-hunt-23)

### At a glance
**Definition:** access control fails when users act outside their intended permissions — the app checks you're **authenticated** but not **authorized** for the specific object or action. When a user-controlled parameter references an object directly, it's an **Insecure Direct Object Reference (IDOR)**.
**Think of it like:** a key card that's valid (you checked in) but also opens rooms 1002, 1003, 1004 — the lock checks "real guest key?" not "is this *their* room?"
**Maps to:** the lock checking only "real key" = verifying login but not object ownership (IDOR) or role (vertical escalation).
**Placement:** OWASP **2025 A01 Broken Access Control** (2021 A01 — #1) · **CWE-284 / CWE-639 (IDOR)**

### How it works
**Patterns:** **horizontal** (reach another user's resources at the same level — change `/myaccount?id=123` to `124`; unpredictable GUIDs still need a check); **vertical** (reach privileged functionality — `/login/home.jsp?admin=true`, or force-browse `/admin`); **multi-step** (rules enforced on some steps, ignored on others). Other routes: tampering URL/hidden fields, missing authz on POST/PUT/DELETE APIs, JWT/cookie tampering, CORS abuse, force browsing.

**Why SAST can't catch it:** the code `GET /orders/{id}` looks normal — it's a *missing* check, provable only at **runtime with two users**. The best proof that no single tool is enough.

### Impact
Access, modify or delete other users' data; reach admin functions. Confidentiality/Integrity/Availability all in play.

### Where to look
Any object reference in a request (`id`, `account`, `order`, `file`), admin URLs/methods, and multi-step flows.

### How to find it
**Black-box:** understand how access control works per privilege level; log in as user A, capture a request with an object id, replay as user B (or logged out) — if you get A's data, IDOR. Force admin-only URLs/methods as a normal user. Automate with Burp **Autorize**. **White-box:** look for system-defaults-to-open, weak/missing checks on functions/resources, missing POST/PUT/DELETE authz, client-side-only decisions.

### Exploitation SOP
```text
GET /api/account/1002/statement      (your session) → someone else's statement   (IDOR)
POST /api/users/5/role {"role":"admin"}  (normal user) → vertical escalation
```
Spot-the-bug (from the source): a `deleteOrder(id)` that fetches and deletes the order **without checking it belongs to the current user**.

**IDOR hunting & bypass tips [PayloadsAllTheThings].**
- **Find the identifier** — numeric (`id=19`), a common name/email param, a weak-PRNG value, a *hashed/encoded* id (decode base64/hex/predict the hash input), or a wildcard the API accepts (`id=*`).
- **Defeat a filter on the id:** change the **method** (`POST → PUT`/`PATCH`), change the **content-type** (`XML ↔ JSON`), wrap the value in an **array** (`{"id":19} → {"id":[19]}`), or use **parameter pollution** (`user_id=me&user_id=victim`).
- **Hidden object IDs** often sit in a second endpoint (export, print, `.json`, GraphQL) that reuses the same object without the UI's check — try appending `.json` or swapping the API version.
- Automate the diff with **Burp Autorize** / **AuthMatrix** (replay each request as a low-priv user and flag 200s).

### Vulnerable vs secure code
```java
// ❌ no ownership check
Order order = orderRepository.getOne(id);
orderRepository.delete(order);
// ✅ verify the object belongs to the requesting user, e.g.
//    WHERE id = ? AND owner_id = :currentUser  (deny by default)
```

### Prevention
- **Deny by default** (except public resources).
- Verify authorization **server-side on every request**, including a per-object **ownership check**.
- Least privilege throughout; consider ABAC (NIST SP 800-162) over plain RBAC.
- Don't rely on hidden UI or guessable IDs; unpredictable references are defence-in-depth, not the control.

### Tools, commands & labs
Burp Autorize; two accounts. Access Control slide deck; PortSwigger access-control labs.

### Interview Q&A
**Q: What is IDOR and why can't SAST catch it?** "IDOR is when the app uses an id from the user, like `/orders/1001`, to fetch an object without checking it belongs to them — so I change it to `1002` and see someone else's order. Authentication is fine; authorization is missing. SAST can't catch it because the code looks normal — it's a missing check, provable only at runtime with two accounts. The fix is a server-side ownership check on every object access: `WHERE id = ? AND owner_id = current_user`."

**Q: IDOR vs privilege escalation?** "IDOR is the bug; privilege escalation is the outcome. IDOR usually escalates horizontally, to another user's data, but you can escalate without IDOR — a hidden admin page, tampering a role field, mass assignment, or a server exploit."

### Revision box
- Broken access control = authenticated but not authorized (OWASP A01, CWE-284).
- Horizontal (IDOR, other users) · vertical (admin) · multi-step.
- SAST can't see it → test with **two accounts** (DAST/manual).
- Fix: **deny by default + server-side ownership/role check on every object + least privilege**.

☐ Change an id → others' data? ☐ Admin functions reachable as a normal user? ☐ POST/PUT/DELETE protected? ☐ Every step checked? ☐ Deny-by-default + ownership checks?

### Common mistakes & conflicts
- Relying on hidden UI links or guessable/GUID ids instead of a check.
- Protecting GET but not POST/PUT/DELETE.

### Related topics
[WEB-FND-01 · Core concepts](#web-fnd-01) (authN vs authZ) · [WEB-IAM-04 · JWT](#web-iam-04) · [WEB-IAM-05 · GraphQL](#web-iam-05) (object-level authz) · [WEB-LOG-01 · Business Logic](#web-log-01)

### Sources
Broken Access Control slide deck · Web_Security_Complete_Reference.docx (ch.7) · Web_Security_SUPER_Study_Note.md (§6) · WebAppSec_Interview_Answer_Sheet.md (Part 4a, Part 7) · WebAppSec_Masterclass_Progress.md (topic 5) · AppSec_SUPER_Study_Note.md (§9 BOLA/IDOR) · [PayloadsAllTheThings] *Insecure Direct Object References* (id discovery, method/content-type/array/HPP bypasses, Autorize)
