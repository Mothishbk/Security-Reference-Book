<!-- status: done -->
## WEB-THM-01 · Hammer (TryHackMe) {#web-thm-01}

### At a glance
**Target:** `hammer.thm` · **Platform:** TryHackMe · **Theme:** exploiting the **authentication process**.
**Chain:** content discovery → leak a valid email from a `logs` folder → brute-force a time-boxed 4-digit OTP with ffuf → bypass rate limiting with `X-Forwarded-For` → reset the password → fix short cookie expiry → tamper a JWT (`role=admin`) → execute commands by putting the modified token in the **`Authorization` header** (not just the cookie).
**Flags:** 2. **Key lesson:** when the front-end won't let you edit a request (here the `Authorization: Bearer` header), move to Burp and modify it on the back-end.

### Methodology mapping
Mapped to the book's **8-step URL pentest** ([WEB-MTH-01](#web-mth-01)): **Permission → Recon → Map → Scan → Test → Prove → Report → Retest.**

| Phase | On Hammer | Technique / topic |
|---|---|---|
| **Permission** | Authorised TryHackMe room; connect via VPN / AttackBox before touching the target. | scope first |
| **Recon** | No service on 80/443 → `nmap -p-` finds **SSH 22** + **HTTP on a high port (~1337)**; read login vs forgot-password errors (generic vs "invalid email" → email is an oracle); **view source** → the `HMR<name>` directory-naming comment. | fingerprint, error-message analysis |
| **Map** | Walk the auth surface (login, forgot-password, reset); **ffuf** the web root → `css`, `js`, `images`, **`logs`**. | content discovery → [WEB-MTH-01](#web-mth-01) |
| **Scan** | Mine `logs` → evidence of **rate-limiting**, the valid email **`tester@hammer.thm`**, and the dirs `restricted` / `admin login` / `protected`. | information exposure |
| **Test** | *Authentication* → reset issues a **4-digit OTP** (~160 s); brute with **crunch + ffuf**. *HTTP/request layer* → **`X-Forwarded-For`** rotation defeats the **rate limit** (and survives a lockout + machine reset). *Session* → extend the short **cookie expiry**. *JWT* → decode the `token`, set **`role=admin`**, re-sign with the leaked **`key`**. | [WEB-IAM-01](#web-iam-01) · headers · [WEB-IAM-04](#web-iam-04) |
| **Prove** | Log in with the reset password → **Flag 1**. Run a command, but only after the modified token is placed in **both** the cookie **and** the **`Authorization: Bearer` header** (via Burp) → **Flag 2**. | impact demonstration |
| **Report** | Findings: pre-auth email enumeration, weak OTP + bypassable rate-limit, tamperable JWT with a reachable signing key, trust of a client-supplied header → **High/Critical**. | CVSS → [WEB-MTH-01](#web-mth-01) |
| **Retest** | After fixes, confirm: rate-limit keyed server-side (not `X-Forwarded-For`), JWT signature verified with a secret-protected key, `Authorization` no longer honouring a tampered token, generic reset messages. | verify remediation |

### Reasoning chain — what was checked first, and why
Each step is driven by what the previous one revealed. **Connectivity of the chain:** hidden port → app → error-message oracle → valid email → `logs` → reset/OTP → (rate-limit → `X-Forwarded-For`) → session → JWT → `Authorization` header → RCE.

1. **Check 80/443 first** *(why: the default web ports are the cheapest path to the app).* → Nothing there, so the app must be on another port → **`nmap -p-`** *(why `-p-`: a default scan only covers common ports and would miss a service on ~1337).* → found SSH + HTTP-high-port.
2. **Compare error messages before any tooling** *(why: an auth form often leaks validity for free).* Login is **generic** (no leak); forgot-password says **"invalid email"** — it distinguishes valid from invalid addresses → **the email field is an oracle**, so the immediate sub-goal becomes *find a valid email*.
3. **View source next** *(why: comments/hidden hints are free recon before heavy fuzzing).* → the `HMR<name>` naming convention (kept as context).
4. **Only now fuzz directories** *(why: manual recon is exhausted; discover hidden content).* Of `css/js/images/logs`, **check `logs` first** *(why: the other three are default framework folders — `logs` is the anomaly, and anomalies carry the finding).*
5. `logs` yields the **valid email + proof of rate-limiting + more dirs** → you can now drive the **password-reset** flow (the only path the email oracle pointed to).
6. Reset issues an **OTP** → **choose ffuf, not Intruder** *(why: the code expires in ~160 s and Burp Community throttles Intruder; ffuf finishes in time).* Build the space with **crunch** *(why 4-digit numeric: that's the OTP format — no point fuzzing letters).*
7. Brute trips the **rate limit** *(anticipated from step 5)* → add **`X-Forwarded-For`** *(why: the app keys its limit on the client IP and trusts this header, so rotating it per request looks like many sources).*
8. Valid OTP → reset password → **Flag 1**. Session dies instantly → **extend the cookie expiry** *(why: otherwise you're logged out before you can act).*
9. A **JWT** controls access → tamper **`role=admin`** *(why: authorization is derived from the token; admin unlocks the command feature).* **Keep the email** *(why: `admin@hammer.thm` doesn't exist, so changing the subject breaks the token).* Re-sign with the **leaked `key`**.
10. Command blocked on the front-end → **move to Burp** *(why: client-side checks are advisory; the server is the real boundary).* Still blocked → the **`Authorization: Bearer` header still held the old token** *(why it matters: the server authorizes on the Bearer token, not the cookie, so the cookie edit alone was cosmetic — and the front-end can't edit that header).* Put the tampered token in **both** → **Flag 2**.

### Approach (phases)
1. **Enumerate services** — nothing on 80/443; full port scan finds SSH + HTTP on a high port.
2. **Enumerate the auth surface** — read error messages, view source, fuzz directories.
3. **Find an identity** — a `logs` folder leaks a valid email.
4. **Beat the OTP + rate limit** — crunch wordlist + ffuf + `X-Forwarded-For`.
5. **Persist the session** — extend the short cookie expiry.
6. **Privilege-escalate via JWT** — tamper `role`, then fix the header gotcha in Burp.

### Full flow (every step, detours included)
1. Map the host: `<IP>  hammer.thm`; start **Burp** in the background.
2. No service on **80/443** → **`nmap -p- -oN hammer.thm <IP>`** → **22/SSH** and **HTTP on a non-standard high port (~1337)** (exact port unclear in the transcript audio).
3. Land on a **login page**. Enumerate auth:
   - Login error is **generic** ("invalid username or password") → no leak.
   - Forgot-password → **"invalid email address"** → implies a **valid** email advances the flow. **Goal: find a valid email.**
4. **View source** (`Ctrl+U`): forgot-password page → a hidden field, nothing else; **home/login page → a comment revealing the directory naming convention `HMR<name>`.**
5. **Fuzz directories** — `ffuf -w <web-content-wordlist> -u http://hammer.thm:1337/FUZZ` → **`css`, `js`, `images`, `logs`**. Triage all four (css=Bootstrap, js=nothing, images=one image, **`logs`=the unusual one**).
6. **Mine `logs`** → evidence of a **rate limit**, a server "deny" config, the **valid email `tester@hammer.thm`**, and extra directories: **`restricted`, `admin login`, `protected`** (`lockout` skipped).
7. **Reset password** for `tester@hammer.thm` → a **4-digit OTP**, valid only **~160 s**.
   - **⚠ Burp Intruder is too slow** for 10,000 codes in that window → **✔ switch to ffuf.**
8. **Build the wordlist:** `crunch 4 4 0123456789 -o otps.txt` (→ 10,000; verify `wc -l`).
9. **Build the ffuf brute** from *Copy as cURL*: `-X POST`, keep `--data`, keep User-Agent + Cookie, skip Accept-Language/encoding, filter the failure body (`-fr "invalid"`), silent (`-s`).
10. First run → **"rate limit exceeded"**. **✔ Bypass with `X-Forwarded-For`** (spoofs source IP; app trusts it) — set `-H "X-Forwarded-For: FUZZ"` so it **rotates every request**.
11. **⚠ Still temporarily locked out → reset the machine** (new IP). *Recap before reset: four dirs; `logs` suspicious → email `tester@hammer.thm` + dirs `restricted`/`admin login`/`protected`; rate-limiting is why the lockout happened.* Real-world: wait **30–60 min** after a lockout.
12. New IP → update hosts → re-run ffuf with the **session cookie** for `tester@hammer.thm` and **`X-Forwarded-For` present** → **valid OTP found** → **access granted**.
13. Set **new password = `password`** → log in `tester@hammer.thm` / `password` → **🚩 Flag 1.**
14. **⚠ Auto-logged-out** — cookie expiry too short. Log back in; two cookies: **`PHPSESSID`** + a **`token`**. **✔ Extend the cookie expiry** (e.g. token +1 day); right after login **change expiry then refresh** → stay logged in.
15. Find a **key file** → its content includes a **JWT** (the `token`). **Decode** it (jwt.io / jwt_tool) → payload has a **`key`** (noted in the HTML folder) and a **`role`**.
16. **Tamper:** set **`role=admin`**. **⚠ Also changed email → `admin@hammer.thm`** → **"email doesn't exist"** → **✔ keep the original email**, change only the role; re-sign with the recovered `key`, paste back, refresh.
17. Try to **run a command** → **"command not allowed"** (front-end block). **✔ Use Burp:** intercept → Repeater → **`ls` works**.
18. **⚠ `cat <flag>` → "command not allowed"** again. **Root cause:** the **Cookie** carries the **modified** token, but the **`Authorization: Bearer`** header still holds the **old** token — and the **front-end can't edit that header**. **✔ In Burp, put the modified token in the `Authorization` header too** → command runs → **🚩 Flag 2.**

### Exploits & data inventory
- **Hosts/ports:** `hammer.thm`; SSH 22; HTTP high port (~1337).
- **Directories:** `css`, `js`, `images`, **`logs`**; from logs → `restricted`, `admin login`, `protected`, `lockout`.
- **Identity:** `tester@hammer.thm` (valid); `admin@hammer.thm` (does **not** exist).
- **Creds set:** password reset to `password`.
- **Cookies:** `PHPSESSID`, `token` (a **JWT**); JWT fields `key`, `role` (tampered to `admin`).
- **Exploits:** OTP brute-force (crunch+ffuf) · **rate-limit bypass via `X-Forwarded-For`** · cookie-expiry extension for session persistence · **JWT role tamper + re-sign with leaked key** · **Authorization-header injection of the modified token** for command execution.

### Techniques → SRB mapping
- [WEB-IAM-01 · Authentication](#web-iam-01) — OTP brute-force, rate-limit bypass, lockout/cookie-expiry.
- [WEB-IAM-04 · JWT Attacks](#web-iam-04) — decode → `role=admin` → re-sign with leaked key; **cookie token vs `Authorization` header**.
- Headers — `X-Forwarded-For` trust/spoofing for rate-limit and internal-access bypass.
- Tools: **nmap**, **ffuf**, **crunch**, **Burp Suite**, **jwt.io/jwt_tool**.

### Gotchas (in order)
1. App on a **high port**, not 80/443. 2. **Intruder too slow** → ffuf. 3. **Rate limit** → `X-Forwarded-For`. 4. **Lockout** → machine reset (wait 30–60 min IRL). 5. **Short cookie expiry** → extend + refresh. 6. **Changed email to admin** → didn't exist → revert. 7. **Front-end command block** → Burp. 8. **Authorization header still old token** → fix it in Burp.

### Sources
Source video: <https://youtu.be/P8LEZwLPnc0> · companion note `Hammer_Machine_Notes.docx`.
