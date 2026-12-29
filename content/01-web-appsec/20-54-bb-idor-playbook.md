<!-- status: done -->
## WEB-BB-04 · The IDOR 30-minute playbook {#web-bb-04}

> <span class="tag">`[BugBounty]`</span> · **Goal** the highest-ROI beginner bug — Insecure Direct Object Reference (broken object-level authorisation). This is the exact playbook to run on any new target. *Source: course notes crediting "The XSS Rat" [[R1]](#web-ref-01); see also [Access Control / IDOR](#web-iam-03).*

> **Why IDOR:** most beginners overthink bug bounty — IDOR keeps paying because apps authenticate you but forget to check the object you're requesting is **yours**.

### The playbook
1. **Create two accounts (A and B).** Non-negotiable — you can't prove broken access control with one account.
2. **Browse the whole app as A with Burp running.** Every feature, every button — let the proxy log it all.
3. **Collect every identifier you see:** numeric IDs, UUIDs, emails, usernames, filenames. Check URLs, JSON bodies, headers and cookies — not just the obvious places.
4. **Replay A's requests with B's session token.** Can B read, edit or delete A's data? That's your bug.
5. **Test every HTTP method.** `GET` is often locked down while `PUT`, `PATCH`, `DELETE` on the same endpoint are wide open.
6. **Poke the edges:** old API versions (`/v1/` instead of `/v3/`), renamed params (`user_id` vs `userId`), and parameter pollution.
7. **"We use UUIDs" is not a fix.** Look for places UUIDs leak: invite links, emails, shared documents, public profiles.
8. **Report it properly:** A's request, B's response, the exact data exposed, and the real-world impact. *Impact is what gets you paid.*

### Confirm vs false positive
Use two **separate** accounts and swap only the session token (not the IDs the UI would normally send) so the result is unambiguous. Burp's **Autorize** extension automates this across the whole app.

> **Benign proof — stop at the finding.** Prove B can reach A's object with one record and a screenshot; don't enumerate every user's data.

**Practice it:** safe labs in [WEB-BB-05](#web-bb-05). **Theory:** [Access Control / IDOR (BOLA)](#web-iam-03).
