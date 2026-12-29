<!-- status: done -->
## WEB-LOG-01 · Business Logic Vulnerabilities {#web-log-01}


> **Level** Intermediate · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** abuse an intended workflow with valid requests.  
> **🔧 Payload bank** [Rate-Limit, Brute-Force and CAPTCHA Bypass](#web-hunt-31) · [Business Logic Vulnerabilities](#web-hunt-41)

### At a glance
**Definition:** flaws in the design and implementation that let an attacker elicit unintended behaviour, stemming from flawed assumptions about how users would behave. No malformed input — the rules just weren't enforced.
**Think of it like:** booking −1 nights so the refund logic *credits* your card. Nothing was "hacked" — you used the rules in a way the designer never imagined.
**Maps to:** the workflow = the app's intended flow · the −1 = an input/step order the design assumed could never happen and never validated server-side.
**Placement:** OWASP **2025 A06 Insecure Design** (2021 A04) · **CWE-840 / CWE-841**

### How it works
*Four worked examples from the source.*
1. **Change another user's password.** End-users send old+new+confirm; admins send only username+new+confirm, controlled by the same backend. If `existingPassword` is null the code *assumes an administrator* and returns true — so a regular user changes anyone's password by omitting the old password.
2. **Bypass checkout.** Stages: browse → finalise basket → payment → delivery. The user jumps from stage 2 straight to stage 4, finalising delivery without paying.
3. **Beat a business limit.** A bank blocks transfers over $10,000. Negatives were overlooked: to move $20,000 A→B, initiate −$20,000 B→A, clearing the approval test.
4. **Cheat bulk discounts.** Add a qualifying item to trigger a cart-wide discount, then remove it — the discount stays and checkout happens at the discounted price.

### Impact
Access/modify/delete data, financial loss, limit bypass — depends entirely on the abused workflow.

### Where to look
Multi-step flows, prices/quantities, coupons, approval thresholds, role-dependent features sharing a backend.

### How to find it
Map every component and how it operates (review code if available); for each, determine the business flow and the assumptions the designers made; test every use case **outside** the intended flow. **Automated scanners are poor at logic flaws — largely manual.**

### Exploitation SOP
Try: negative / zero / huge values; skip or reorder steps; replay; tamper hidden or client-set prices; remove a qualifying item after a benefit is applied; call `/checkout/complete` before `/payment`.

**E-commerce test catalogue [PayloadsAllTheThings].**
- **Discount stacking / reuse** — apply the same code many times, combine mutually-exclusive codes, or re-apply after partial refund.
- **Delivery-fee manipulation** — change the shipping option/amount in the request after the quote; set it negative or zero.
- **Currency arbitrage** — pay in a weak currency while being credited in a strong one (or vice-versa) when the converter runs on client-supplied values.
- **Rounding errors** — buy fractional quantities so per-unit rounding nets you value (e.g. 0.49→0 on each of many lines); abuse sub-cent precision.
- **Refund / cancel abuse** — refund more than paid, refund and keep the goods, or cancel after the benefit is consumed.
- **Premium-feature access** — hit a paid feature's endpoint directly, or flip a `plan`/`isPremium` field the server trusts.

Always confirm the price/limit/entitlement is **recomputed server-side** on the final action — client values are advisory only.

### Vulnerable vs secure code
```java
// ❌ assumes "no old password ⇒ admin"
if (null == existingPassword) { return true; }   // skips verification
```

### Prevention
Document every design assumption; comment code with each component's purpose, assumptions and client-side callers; write code clearly; perform security-focused design reviews; enforce every rule **server-side** (prices, quantities, step order).

### Tools, commands & labs
Manual testing, Burp Repeater; PortSwigger logic-flaws labs.
- **TryHackMe machine:** [WEB-THM-02 · Injectic](#web-thm-02) — a "safety" feature (a service that **re-inserts default credentials into `users` if the table is deleted/corrupted**) turned into the attack path: drop the table → the service reseeds known **default super-admin creds** → log in.

### Interview Q&A
**Q: What are business logic flaws and why do scanners miss them?** "Abusing the app's legitimate workflow — a negative quantity for a refund, skipping payment, reusing a one-time coupon, editing a client-side price. Every request is valid, so there's no pattern to match; it needs a human who knows how the app should behave. The fix is to enforce every rule server-side and document the design assumptions."

### Revision box
- Business logic = valid requests used wrongly; flawed assumptions (CWE-840).
- Examples: null-old-password = admin · skip payment · negative transfer · remove item after discount.
- Scanners can't find these — **manual only**.
- Fix: **enforce every rule server-side + document assumptions**.

☐ Listed each feature's assumptions? ☐ Tried skipping/reordering steps? ☐ Negative/zero/huge values? ☐ Removed a qualifying item after a benefit? ☐ Server (not UI) enforces each rule?

### Common mistakes & conflicts
- Trusting client-set prices/quantities.
- Enforcing a rule on one step but not another.

### Related topics
[WEB-IAM-03 · Access control](#web-iam-03) · [WEB-LOG-02 · Race Conditions](#web-log-02) · [WEB-IAM-01 · Authentication](#web-iam-01) (the password-change example)

### Sources
Business Logic slide deck · Web_Security_Complete_Reference.docx (ch.9) · Web_Security_SUPER_Study_Note.md (§8) · WebAppSec_Masterclass_Progress.md (topic 14) · [PayloadsAllTheThings] *Business Logic Errors* (discount/refund abuse, delivery-fee & currency manipulation, rounding errors)
