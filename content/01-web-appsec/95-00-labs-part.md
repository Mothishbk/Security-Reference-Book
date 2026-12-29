<!-- status: done -->
# TryHackMe Machines {#web-thm}

Worked **TryHackMe machine** walkthroughs that put the theory to work. Each page reconstructs the **full approach and flow** of a target — **every step, including the dead-ends, resets and wrong turns** — maps it onto the book's **testing methodology** ([WEB-MTH-01](#web-mth-01)), inventories every exploit and data point, and links back to the topic pages. Use these to see how the individual techniques chain together on a real target, in methodology order.

**The methodology spine used on every machine** (8-step URL pentest, WSTG style):
**Permission → Recon → Map → Scan → Test → Prove → Report → Retest** — and within *Test*, the end-to-end order *Recon → Authentication → Authorisation → Injection → Client-side → HTTP/request layer → Server-side → Business logic → Information exposure → Validate → Report.*

| Machine | Platform | Methodology headline | Chains into |
|---|---|---|---|
| [WEB-THM-01 · Hammer](#web-thm-01) | TryHackMe | Recon/Scan a hidden port → Map the auth surface → Test: break OTP + rate-limit → Prove: JWT→RCE | [WEB-IAM-01](#web-iam-01) · [WEB-IAM-04](#web-iam-04) |
| [WEB-THM-02 · Injectic](#web-thm-02) | TryHackMe | Recon source + dirs → Map two logins → Test: SQLi + logic + SSTI → Prove: RCE | [WEB-INJ-01](#web-inj-01) · [WEB-LOG-01](#web-log-01) · [WEB-INJ-06](#web-inj-06) |
| [WEB-THM-03 · Cypher Stream](#web-thm-03) | TryHackMe | web-app → root: score forgery → cmd injection → derived creds + PTY su → root-run job | [WEB-INJ-05](#web-inj-05) · [WEB-MTH-02](#web-mth-02) |

> These are authorised lab targets. The flow is kept faithful to the source walkthrough, detours included, because the detours are the method.
