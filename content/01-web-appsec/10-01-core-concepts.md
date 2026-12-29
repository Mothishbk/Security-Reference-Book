<!-- status: done -->
## WEB-FND-01 · Core security concepts {#web-fnd-01}


> **Level** Beginner · **Prereqs** none · **Goal** explain the core security terms and the CIA/▲ trade-offs in your own words.

### At a glance
**Definition:** the vocabulary every finding is described in: the **CIA triad** for impact, and the three jobs of **authentication → session management → access control**.
**Think of it like:** a hotel. Showing your passport at check-in is *authentication*. The key card that proves you already checked in is the *session*. Your card opening *your* room and not the manager's office is *access control*.
**Maps to:** passport = login (password, MFA, NTLM/Kerberos) · key card = session cookie · which doors open = authorization checks.

### Key ideas

**The CIA triad.** Impact is always described with three properties, and many bugs also chain toward **remote code execution (RCE)** on the host.

| Property | Broken when… | Example |
|---|---|---|
| **Confidentiality** | data is viewed without authorisation | SQLi dumps usernames and passwords |
| **Integrity** | data is modified without authorisation | SQLi alters records |
| **Availability** | data is deleted or the service is denied | SQLi deletes rows; DoS |

**Authentication vs session vs access control (the #1 confusion)**

| Job | Question it answers | Mechanisms |
|---|---|---|
| **Authentication** | *Who are you?* | HTML form login, multi-factor authentication, Windows-integrated (NTLM / Kerberos) |
| **Session management** | *Are you still the same person?* | Session cookie issued after login, e.g. `Set-Cookie: session=66htna8ujukmhj` |
| **Access control (authorization)** | *What are you allowed to do?* | Server-side permission and ownership checks on every request |

**Types of access control**

| Type | Restricts | Example |
|---|---|---|
| **Vertical** | functions reserved for a higher privilege level | admin-only functions |
| **Horizontal** | resources of other users at the same level | user A's orders vs user B's |
| **Context-dependent** | actions based on application state / workflow | stopping steps being done out of order |

**The two rules that cover ~90% of web security**
1. **Never trust anything the user sends:** always check it **on the server**.
2. **Prefer an allow-list** (what is permitted) over a **block-list** (what is banned).

Almost every fix in this book is one of these two ideas in a different form.

**Testing perspectives**

| Box | Tester knows | Typical activity |
|---|---|---|
| **Black-box** | nothing; works only from the running app | external attacker simulation, DAST |
| **Grey-box** | partial info or credentials | authenticated testing |
| **White-box** | everything, including source code | code review, SAST |

Combining black-box and white-box testing is the most effective approach. Most white-box work still validates findings against the running app.

### Interview Q&A

**Q: What is the difference between authentication and authorization?**
"Authentication is **who you are**: proving identity with a password, MFA or a certificate. Authorization is **what you're allowed to do**: permissions checked after login. Authentication comes first. Logging into a bank app is authentication; being allowed to see only *your* accounts and not the admin panel is authorization. Broken authorization is Broken Access Control and IDOR; broken authentication is weak passwords, no MFA or session flaws."

**Q: Why are most serious breaches access-control failures?**
"Because the user *is* who they say (authenticated) and the session *is* valid, yet the app never checks that the object belongs to them. Authentication is not authorization, and the code often looks completely normal: the bug is a *missing* check."

**Q: What two principles tie all of web security together?**
"First, **fix the root cause, don't block-list**: parameterise queries, encode output, and allow-list what you trust. That same idea fixes SSRF, CORS, Host header, OAuth redirects and JWT algorithms. Second, **no single tool catches everything**: SAST reads code, DAST proves exploitability, SCA checks dependencies, and access-control and logic bugs need manual testing. That's defence in depth."

### Revision box
- **CIA** = Confidentiality (view) · Integrity (modify) · Availability (delete / deny). Many bugs chain to **RCE**.
- **Authentication** = who you are · **Session** = still you · **Access control** = what you may do.
- Access control types: **vertical** (privilege level) · **horizontal** (same level, other user) · **context-dependent** (workflow state).
- Two rules: **check on the server** · **allow-list over block-list**.
- Black-box = running app only · white-box = adds source code · combine both.

☐ Can I name the CIA impact of a finding? ☐ Is it an authN, session or authZ failure? ☐ Is the fix server-side and allow-list based?

### Common mistakes & conflicts
- Mixing up **authentication** and **authorization**: a valid login says nothing about what the user may access.
- **CIA triad ≠ Source/Sink/Sanitizer.** CIA describes the *goals* (impact); Source/Sink/Sanitizer describes *how a vulnerability works*. See [WEB-FND-03](#web-fnd-03).

### Related topics
- [WEB-FND-03 · Source → Sink → Sanitizer](#web-fnd-03): how input becomes a vulnerability.
- [WEB-IAM-01 · Authentication](#web-iam-01) and [WEB-IAM-03 · Access control & IDOR](#web-iam-03): the deep dives on each job.

### Sources
Web_Security_Complete_Reference.docx (Foundations) · Web_Security_SUPER_Study_Note.md (Part A, two rules) · AppSec_SUPER_Study_Note.md (§3, §18) · WebAppSec_Interview_Answer_Sheet.md (Part 7, Part 9) · CyberSecurity_Interview_Cheat_Sheet.md (§2) · Slide decks (SQLi, Access Control, Authentication)
