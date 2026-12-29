<!-- status: done -->
## WEB-LOG-02 · Race Conditions {#web-log-02}


> **Level** Advanced · **Prereqs** [Business logic](#web-log-01) · **Goal** win the TOCTOU window to over-spend/over-redeem.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/race-conditions)  
> **🔧 Payload bank** [Race Conditions](#web-hunt-53)

> ⚠ **Lab / authorised use only — can modify data, run code, or disrupt service.** Use non-destructive proofs; never run in production.

### At a glance
**Definition:** the app checks something and then acts on it, but a second request slips in between the check and the action. Sending many requests at the same instant makes each process as if it were "first".
**Think of it like:** a "one free breakfast per guest" voucher handed to ten waiters simultaneously — in the split-second before the system marks it used, all ten pass the check.
**Maps to:** the simultaneous vouchers = parallel requests fired into the gap between *check* and *act* (TOCTOU).
**Placement:** OWASP **2025 A06 Insecure Design** · **CWE-362 (TOCTOU)**

### How it works
**Time-of-check to time-of-use (TOCTOU):** the gap between "is this allowed?" and "do it" is a window. Firing parallel requests inside it lets several succeed before the state updates — the limit-overrun family.

**Why the window exists [TryHackMe: Race Conditions room].** A web server handles requests in parallel (threads/workers — e.g. Gunicorn `--workers --threads`), so two requests can read-modify-write the same **shared resource** (a DB record, an in-memory counter) at once. Common causes: parallel request execution, concurrent DB read-modify-write, and thread-unsafe third-party libraries/APIs.
**"Two states? Think again."** An action looks binary (*coupon not applied → applied*) but really passes through **hidden intermediate states** (*checking validity → checking constraints → recalculating total → applied*). No "already used" control exists until the **final** state commits, so the whole path is the window — usually only milliseconds wide, which is why requests must arrive near-simultaneously.

### Impact
Redeem a gift card/discount multiple times, withdraw more than a balance, bypass limits, over-purchase limited stock.

### Where to look
Any action with a limit or one-time effect: coupons, transfers, votes, stock.

### How to find it
Identify limited/one-time actions; send many identical requests simultaneously. Burp Repeater's **"send group in parallel"** (single-packet attack over HTTP/2) is the standard technique; compare to sequential.

### Exploitation SOP
Fire the limited action N times at once; if several complete, you've beaten the check (e.g. apply one coupon many times, overdraw an account).

**Landing requests in the same window [PayloadsAllTheThings].** The exploit only works if the requests hit the race window together, so remove network jitter:
- **HTTP/2 single-packet attack** — send ~20–30 requests in **one TCP packet** so the server starts them simultaneously; the standard modern technique, built into **Burp Repeater** ("Send group in parallel") and **Turbo Intruder** (`engine=Engine.BURP2`, `race=True`).
- **HTTP/1.1 last-byte synchronization** — send every request minus its final byte, then release all the last bytes at once.
- **Classes to probe:** *limit-overrun* (redeem a coupon/withdraw/vote more than allowed) and *rate-limit / anti-brute-force bypass* (many guesses before the counter increments). Also time-of-check-to-time-of-use on balance, stock, and one-time tokens.
- Confirm by firing N parallel and counting how many **succeeded** versus the intended limit.

**Burp Repeater tab-group workflow [TryHackMe: Race Conditions room]:** baseline a valid request (e.g. transfer $1) and a rejected one to learn the responses → right-click the POST → **Send to Repeater** → **+ → Create tab group** → **Duplicate tab** (or `Ctrl+R`) ~20× into the group → pick a send mode from the arrow by **Send**:
- **Sequence, single connection** — all requests down one TCP connection; used to test **client-side desync**, not the race itself.
- **Sequence, separate connections** — one connection per request (slower; the race usually fails — e.g. only the first few succeed).
- **Send group in parallel** — the race attack: Repeater fires all ~20 within ~0.5 ms (HTTP/2 single-packet, or HTTP/1.1 last-byte sync). Success = several/all transfers accepted past the balance/limit.

### Vulnerable vs secure code
```text
✅ make check-and-act atomic: DB transaction / row lock / unique constraint
✅ enforce the limit at the data layer, not just in application logic
```

### Prevention
Make the critical section atomic (transactions/locks/unique constraints so only one request succeeds); enforce limits at the data layer; idempotency keys where relevant.

### Tools, commands & labs
Burp Turbo Intruder / single-packet attack; PortSwigger race-condition labs; "Smashing the state machine" (James Kettle); **TryHackMe *Race Conditions* room** (credit-transfer + banking apps — Repeater tab-group parallel send to overdraw/inflate a balance).

### Interview Q&A
**Q: What is a race condition and how do you fix it?** "A check-then-act gap — TOCTOU. I fire many parallel requests so several pass the single-use check before the state updates, letting me redeem a coupon many times or overdraw. The fix is to make check-and-act atomic with a database transaction, row lock or unique constraint, enforced at the data layer."

### Revision box
- Race condition = parallel requests beat a check-then-act gap (CWE-362 TOCTOU).
- Test: Burp "send group in parallel" (single-packet attack).
- Fix: **atomic transactions / locks / unique constraints at the data layer**.

☐ Any limited/one-time action? ☐ Do parallel requests all succeed? ☐ Impact shown (multi-redeem/overdraw)? ☐ Check-and-act atomic?

### Common mistakes & conflicts
- Enforcing a limit only in application logic, not the database.
- Testing sequentially (misses the window).

### Related topics
[WEB-LOG-01 · Business Logic](#web-log-01) · [WEB-IAM-05 · GraphQL](#web-iam-05) (batching) · [WEB-IAM-03 · Access control](#web-iam-03)

### Sources
Web_Security_Complete_Reference.docx (ch.25) · Web_Security_SUPER_Study_Note.md (§22) · AppSec_SUPER_Study_Note.md (§18 #22) · Offensive-Security-Playbook-OneNote-Notes.md (§8.3) · [PayloadsAllTheThings] *Race Condition* (HTTP/2 single-packet attack, HTTP/1.1 last-byte sync, Turbo Intruder, limit-overrun vs rate-limit bypass) · [TryHackMe: Race Conditions room] (process/thread/TOCTOU foundations, shared-resource causes, hidden-states model, Repeater tab-group send modes)
