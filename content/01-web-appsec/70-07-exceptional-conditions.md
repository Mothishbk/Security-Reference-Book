<!-- status: done -->
## WEB-LOG-07 · Mishandling of Exceptional Conditions (incl. truncation) {#web-log-07}


> **Level** Intermediate · **Prereqs** [Business logic](#web-log-01) · **Goal** exploit fail-open/truncation/exceptional conditions.

### At a glance
**Definition:** the app breaks badly on errors — shows stack traces, **fails open** (grants on error instead of denying), leaves transactions half-done, or **silently truncates** input instead of raising an error. New in **OWASP 2025 (A10)**.
**Think of it like:** a name tag that only fits 5 letters — you sign in as "Adminxyz", the clerk silently cuts it to "Admin", and now your tag says you're the manager.
**Maps to:** silent truncation = the database cutting an over-long value instead of erroring, creating a value the app never validated.
**Placement:** OWASP **2025 A10 Mishandling of Exceptional Conditions** *(new)* · **CWE-755 / CWE-209**

### How it works
**SQL truncation attack.** The username column holds 20 characters. The attacker registers `admin` + spaces + `x` (too long). The app checks this exact name doesn't exist and allows it; the database silently truncates to `admin` + spaces; because many databases ignore trailing spaces in comparisons, a **second "admin" account** now exists. Root cause: poor exception handling — the database should error and the app should reject, not quietly cut.
Related failures: verbose stack traces on error (info disclosure), **fail-open** authorization (error path grants access), and transactions left half-complete.

### Impact
Duplicate/privileged accounts (truncation), auth bypass (fail-open), inconsistent state (half-done transactions), information disclosure (stack traces).

### Where to look
Length-limited fields (username, email), error/exception paths in authorization code, multi-step transactions.

### How to find it
Send over-length input and check whether it's truncated instead of rejected; force errors and observe whether the app fails open or leaks a trace; interrupt a transaction and check for a half-done state.

### Exploitation SOP
Register `admin` + padding spaces + extra char; if the app accepts it and the DB truncates, you gain a second `admin` account. Trigger error paths to test for fail-open behaviour.

### Vulnerable vs secure code
```text
✅ validate length in the app and trim/reject over-length input
✅ enable DB strict mode so it errors instead of truncating
✅ unique constraint on usernames
✅ fail CLOSED (deny on error) + generic error messages + roll back unfinished transactions
```

### Prevention
Validate input length and reject (don't "fix") bad input; DB strict mode; unique constraints; global error handler; **fail closed**; roll back; generic errors.

### Tools, commands & labs
Burp (over-length payloads); covered in the interview answer sheet (Part 4c).

### Interview Q&A
**Q: What is the SQL truncation attack and how do you fix it?** "The app checks a long username doesn't exist and allows it; the database silently truncates it, creating a duplicate of an existing account — like a second admin. The root problem is poor exception handling: the database should error, not quietly cut. The fix is to validate length in the app, enable strict mode so the DB errors, add a unique constraint, and fail closed with a generic message. It's OWASP 2025 A10."

### Revision box
- A10 (2025, new) = fail-open, stack traces, half-done transactions, **silent truncation** (CWE-755).
- Truncation → duplicate/privileged account.
- Rule of thumb: when input is wrong or too long, **reject it, don't "fix" it**.
- Fix: **validate length + DB strict mode + unique constraint + fail closed + roll back**.

☐ Over-length input truncated instead of rejected? ☐ Error path fails open? ☐ Transactions roll back on error? ☐ Generic errors?

### Common mistakes & conflicts
> **⚠ Note:** "Trunc" is interpreted as **truncation** (the SQL truncation attack); the source question bank uses the shorthand "exception handling for Trunc". [ASSUMED] If the course meant another exceptional condition, adjust.
- Fail-open authorization (granting on error).

### Related topics
[WEB-INJ-01 · SQL Injection](#web-inj-01) · [WEB-SRV-08 · Information Disclosure](#web-srv-08) (stack traces) · [WEB-IAM-01 · Authentication](#web-iam-01)

### Sources
WebAppSec_Interview_Answer_Sheet.md (Part 4c, truncation) · WebAppSec_Interview_Question_Bank.md (§1) · WebAppSec_Interview_QA_Sheet.pdf · OWASP 2025 A10 (Answer Sheet Part 1)
