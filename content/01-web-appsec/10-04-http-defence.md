<!-- status: done -->
## WEB-FND-04 · HTTP, encoding & the four web-defence tasks {#web-fnd-04}


> **Level** Beginner · **Prereqs** [Core concepts](#web-fnd-01) · **Goal** read an HTTP exchange and spot the four web-defence tasks.

### At a glance
**Definition:** the protocol facts and data formats you meet in every test, and the four jobs a web application must do safely.
**Think of it like:** encoding = translating into another language (anyone with a dictionary can read it) · encryption = a locked box (only the key holder opens it) · hashing = a fingerprint (you can't rebuild the person, but you can check a match).

### Key ideas

**HTTP essentials**
- HTTP is **stateless**, request–response, application-layer. **HTTPS** = HTTP over SSL/TLS for confidentiality + integrity.
- **Cookies** carry state; **sessions** use cookies, URL rewriting or hidden fields.
- **Methods:** GET, POST, HEAD, PUT, TRACE, OPTIONS.
- **Web stack:** server-side (Apache / IIS / Node; PHP / Python / Ruby; ASP.NET / Django / Java; Oracle / MSSQL / MySQL / NoSQL) + client-side (HTML / JS).

**Encodings you will meet:** URL (`%20`), Unicode, HTML (`&quot;`, `&lt;`), Base64, Hex.

**Encoding vs encryption vs hashing**

| | Reversible? | Key? | Purpose | Examples |
|---|---|---|---|---|
| **Encoding** | Yes, by anyone | No | Format / usability | Base64, URL encoding, HTML encoding |
| **Encryption** | Yes, with the key | Yes | Confidentiality | AES (symmetric), RSA (asymmetric), TLS |
| **Hashing** | No (one-way) | No | Integrity, password storage | SHA-256 (integrity), bcrypt / Argon2 (passwords) |

- **Symmetric** = one shared key (AES). **Asymmetric** = public key encrypts, private key decrypts (RSA; TLS uses it to exchange keys).
- **Salt** = a unique random value per user before hashing, so identical passwords get different hashes and **rainbow tables** fail. A **slow** hash (bcrypt / scrypt / Argon2) defeats brute force. Bcrypt format `$2a$12$…` = version · cost factor 12 · salt + hash.

**The four web-defence tasks**

| Task | Covers | Notes |
|---|---|---|
| **T1 Handle user access** | authentication, session management, access control | see Part 6 |
| **T2 Handle user input** | allow-list > block-list; sanitisation; parameterised queries; boundary / multilevel validation; semantic checks; canonicalisation | *most web bugs are a T2 failure* |
| **T3 Handle attackers** | graceful errors (no verbose messages), logging / audit, alerting, reacting (slow down / lock) | |
| **T4 Manage the app** | the admin interface | is itself a prime target |

### Vulnerable vs secure code
```python
hashlib.md5(password.encode())                       # ❌ fast, unsalted: weak
bcrypt.hashpw(password.encode(), bcrypt.gensalt())   # ✅ slow + salted
```

### Prevention
Passwords → slow salted hash, never encryption or plain MD5 / SHA-1. Application secrets → secrets manager / env vars (see [Parking lot](#web-app-04) for the DevSecOps detail).

### Interview Q&A
**Q: Encryption vs encoding vs hashing?**
"They solve three different problems. **Encoding** changes the format so systems can handle it, like Base64 or URL encoding. There's no key, so anyone can reverse it; it's for usability, not security. **Encryption** scrambles data with a key so only the key holder can read it; it's reversible with the key and it's for confidentiality, like AES or RSA. **Hashing** is one-way and produces a fixed-size fingerprint, so it's used for integrity checks and password storage, like SHA-256 or bcrypt."

**Q: Is Base64 encryption?** "No. It's encoding: no key, anyone can decode it, no confidentiality. That's why a JWT payload is readable by anyone."

**Q: Why hash passwords instead of encrypting them?** "Encryption is reversible: if the key is stolen, every password can be decrypted at once. A hash can't be reversed, so the app hashes the login attempt and compares. Add a unique **salt** per user to defeat rainbow tables, and use a deliberately **slow** algorithm like bcrypt or Argon2 to make brute force expensive."

### Revision box
- HTTP is **stateless**; cookies / sessions add state.
- Encoding = format (no key) · Encryption = secret (key) · Hashing = one-way fingerprint.
- **Base64 ≠ encryption.**
- **Salt defeats rainbow tables; slow hash defeats brute force.**
- T1 access · **T2 input (most bugs)** · T3 attackers · T4 admin interface.

☐ Is any "secret" only encoded? ☐ Passwords stored with bcrypt / scrypt / Argon2?

### Common mistakes & conflicts
- Calling Base64 "encryption".
- Using SHA-256 for passwords. It's fine for **file integrity**, but passwords need a **slow, salted** hash.

### Related topics
[WEB-IAM-04 · JWT](#web-iam-04) (Base64 payload) · [WEB-IAM-01 · Authentication](#web-iam-01) (password storage) · [WEB-CLI-01 · XSS](#web-cli-01) (HTML encoding is the fix)

### Sources
CyberSecurity_Interview_Cheat_Sheet.md (§5, §6) · Cybersecurity_Interview_Cheat_Sheet.md (§8) · WebAppSec_Interview_Answer_Sheet.md (Part 2a) · AppSec_SUPER_Study_Note.md (§5)
