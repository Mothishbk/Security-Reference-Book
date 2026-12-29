<!-- status: done -->
## WEB-THM-02 · Injectic (TryHackMe) {#web-thm-02}

### At a glance
**Target:** `inject.thm` · **Platform:** TryHackMe · **Theme:** **injection attacks** (skill assessment).
**Chain:** recon (view-source + dirsearch) → read a developer note revealing an **auto-reseed service** → **SQLi auth-bypass** (front-end filter only, back-end unvalidated, raw payload via Burp) → **`DROP TABLE users`** triggers the service to reinsert **default super-admin creds** → log in as super-admin → **Twig SSTI** on the first-name field → `sort('system')`/`sort('passthru')` → **RCE** → read the flag file.
**Flags:** 2. **Key lesson:** client-side input filtering is not security; and a "safety" auto-reseed feature becomes the exploit path.

### Methodology mapping
Mapped to the book's **8-step URL pentest** ([WEB-MTH-01](#web-mth-01)): **Permission → Recon → Map → Scan → Test → Prove → Report → Retest.**

| Phase | On Injectic | Technique / topic |
|---|---|---|
| **Permission** | Authorised TryHackMe assessment; both machines started, VPN/AttackBox connected. | scope first |
| **Recon** | **View source on every page** → credit "John", a contact email, a **`mail.log`** reference, and the **`/dev` note** (the service that **re-inserts default creds if `users` is deleted/corrupted**). | source review, information exposure |
| **Map** | **dirsearch** → `login.php`, **`admin_login_007.php`**, **`composer.json`** (→ **Twig 2.x / PHP**), `composer.lock`, `photos`, **`flex` (403)**, **phpMyAdmin 4.9.5**, Symfony; note **two** login forms. | content discovery, stack fingerprint → [WEB-MTH-01](#web-mth-01) |
| **Scan** | Triage each hit; pick injection surfaces — the two login forms and a 5-field POST request. | attack-surface mapping |
| **Test** | *Injection* → **SQLi auth-bypass**: front-end "keywords detected" (even URL-encoded) but the **back-end is unvalidated**, so a **raw payload via Burp** logs you in. *Business logic* → stacked **`country=1; drop table users`** forces the service to **reseed default super-admin creds**. *Injection (SSTI)* → first-name reflects `{{7*7}}`→`49`; `import`/`registerUndefined…`/`filter` blocked by the **Twig sandbox**; the allowed **`sort('system')` / `sort('passthru')`** gives RCE. | [WEB-INJ-01](#web-inj-01) · [WEB-LOG-01](#web-log-01) · [WEB-INJ-06](#web-inj-06) |
| **Prove** | Log in as super-admin → admin panel → **Flag 1**. SSTI RCE → list & `cat` the `flex` file → **Flag 2**. | impact demonstration |
| **Report** | Findings: client-side-only input filtering, SQLi auth-bypass, destructive stacked queries + an abusable auto-reseed, Twig SSTI → RCE → **Critical**. | CVSS → [WEB-MTH-01](#web-mth-01) |
| **Retest** | After fixes, confirm: **server-side** parameterised queries (no raw SQL, no stacked queries), the reseed service removed/secured, Twig output escaped / sandbox hardened so `sort`-style callbacks can't execute. | verify remediation |

### Reasoning chain — what was checked first, and why
**Connectivity of the chain:** source/`/dev` note (the win condition) + `composer.json` (the stack) → SQLi auth-bypass (front-end filter vs unvalidated back-end) → `DROP TABLE` reseed (uses the note) → admin panel → reflected field → Twig SSTI → sandbox-aware RCE → flag.

1. **Start `dirsearch` first, then read source while it runs** *(why: parallelise — passive source review costs nothing and usually hands you the plan before the scan finishes).*
2. **Read every page's source before attacking** *(why: recon decides the whole route).* The **`/dev` note** is the single highest-value find — it says dropping/corrupting `users` **auto-reseeds default creds**. That becomes the **win condition** you work towards; everything else is about reaching a place you can inject.
3. **`composer.json` → Twig 2.x** *(why it matters now: the stack tells you the **RCE primitive** you'll reach for later — SSTI — before you've even found the sink).*
4. **Try the discovered credentials first** *(why: a free shortcut if they work).* They all fail → confirms you must find a real injection, not guess.
5. **Attack the login SQLi first** *(why: the login is the gate to the admin panel, and SQLi is the room's theme).* Front-end says "keywords detected" → **check the back-end in Burp** *(why: client-side filtering is advisory; the server is the real control point).* Raw payload works → **the back-end has no validation** → auth bypass as a regular user.
6. **Chain to the win condition:** as a regular user, recall the `/dev` note → you need to **drop `users`**. Find an injection point in a **5-field POST request** → stacked **`country=1; drop table users`** → the service **reseeds default super-admin creds** → log in as super-admin → **Flag 1**. *(This step only works because step 2 told you what dropping the table does and step 5 proved the back-end is unvalidated.)*
7. **In the admin panel, hunt a reflected field** *(why: SSTI needs your input rendered back by the template engine).* Only the **first-name** field reflects → confirm with `{{7*7}}`→`49` → SSTI on Twig (the engine you fingerprinted in step 3).
8. **Weaponise via an ordered payload ladder** *(why: Twig 2.x runs a **sandbox** that whitelists callables, so you enumerate what's allowed).* `import`/`registerUndefined…`/`filter` are blocked; the **`sort` filter is allowed**, so `sort('system')` / `sort('passthru')` smuggles the command through → RCE → `cat` the `flex` file → **Flag 2**.

### Approach (phases)
1. **Recon first** — start dirsearch, then view source on every page.
2. **Read every clue** — the `/dev` note is the whole game plan (auto-reseed on table loss).
3. **Break the login** — prove the back-end lacks the front-end's filter (Burp).
4. **Abuse the logic** — drop the table to force default creds.
5. **Escalate to RCE** — confirm and weaponise Twig SSTI.

### Full flow (every step, detours included)
1. Add host `<IP>  inject.thm`; confirm the site is up.
2. **Start directory brute-force first** (runs in background): `dirsearch -e <ext> -u http://inject.thm`.
3. **View source on every page** (recon habit):
   - **Home** → footer goes nowhere; credit **"Website developed by John"**; a **`…@…` email** and a **`mail.log`** reference.
   - **`/dev`** → two emails incl. a **super-admin** address, and the crucial note: a **service (the "Injectic service") re-inserts default credentials into the `users` table every minute if it is deleted or corrupted.** *(This is the plan.)*
   - **Login page** → includes `function.php`, standard form.
   - **Admin login page** → nothing special, but reveals **`admin_login_007.php`**.
4. **⚠ Credential guessing (all fail):** regular/`password`; super-admin/`super secure password`; the same on the **admin** page; the note's creds — **none work** ("never hurts to try").
5. **dirsearch hits:** `mail.log`, `login.php`, **`composer.json`**, `composer.lock`, `photos`, **`flex` (403)**, forbidden scripts, **phpMyAdmin 4.9.5**, **Symfony**. **`composer.json` → the app uses Twig 2.x (PHP)** → SSTI candidate.
6. **SQLi on the regular login:** first payload → **"keywords detected"** (quote filtered). **⚠ URL-encoding also fails.** Conclusion: **front-end validation only**.
7. **✔ Check the back-end with Burp:** intercept → delete the client-side block → send a **raw SQLi payload via Repeater** → **logged in as a regular user**. The **back-end has no input validation** → **auth bypass**.
8. **Abuse the auto-reseed logic:** find more injection points — a **POST request has five injection points** (`rank`, `country`, …); focus on the **POST data** (ignore the referer). Back-end is unfiltered, so inject a **stacked query**:
   ```
   country=1; drop table users
   ```
   → response **"important table deleted; Injectic service is running to restore; wait 1–2 min"** → **table dropped → DB reseeds default creds**.
9. **Log out → log in as super-admin** with the **default creds** → **"Injectic admin panel 007"** → **🚩 Flag 1.** Next goal: *the hidden file in the `flex` folder*.
10. **Find an SSTI sink:** of profile/emails/admin/last-name/**first-name**, only the **first-name field is reflected** (home/profile). Probe `{{7*7}}` → renders **`49`** → **Twig SSTI confirmed**, injection point = first name.
11. **⚠ SSTI exploitation ladder (every failed attempt):**
    - `_self`/FTP payloads → skip (irrelevant).
    - `registerUndefinedFilterCallback`/import payloads → **"import is not allowed"** / **"not registered"**.
    - `filter('system')` → **"the filter must be enclosed in sandbox mode"** → **⚠ stuck**; asked ChatGPT → the **sandbox** blocks non-closure callables, so **`filter` is unusable**.
    - Try other functions → **`sort` is allowed**: `{{ ['id','']|sort('system') }}` abuses `sort`'s callback to run **`system`** on the element.
    - Several non-working `sort`/`system`/`whoami`/`id` variants; consult **PortSwigger**'s Twig SSTI *detect→identify→exploit* blog + HackTricks (map/reduce/**sort/passthru**). **`passthru`** = PHP "pass data through unmodified", usable like `system`.
    - **✔ Working payload** (after local testing): `{{ ['id']|sort('passthru') }}` → **command output returned** → **RCE**.
12. Run commands via the `sort('passthru')` sink → enumerate → list **`flex`** → a **text file** → `cat` it. **⚠ Looked like an error until the page was refreshed** → **✔ refresh** → file content → **🚩 Flag 2.**

### Exploits & data inventory
- **Hosts/endpoints:** `inject.thm`; `/dev`; `mail.log`, `login.php`, `admin_login_007.php`, `composer.json`, `composer.lock`, `photos`, `flex` (403), **phpMyAdmin 4.9.5**, Symfony.
- **Leads:** a regular email + a **super-admin** email; credit "John"; the **auto-reseed service** (default creds re-inserted every minute on table loss); stack = **PHP + Twig 2.x**.
- **Exploits:** (1) **SQLi auth-bypass** — front-end-only filter, raw payload via Burp; (2) **stacked-query `DROP TABLE users`** (`country=1; drop table users`) → **logic abuse** → default super-admin creds; (3) **Twig SSTI** — `{{7*7}}`→`49`; `import`/`registerUndefined…`/`filter` blocked by sandbox; **`sort('system')` / `sort('passthru')` → RCE**; `cat` the `flex` file.

### Techniques → SRB mapping
- [WEB-INJ-01 · SQL Injection](#web-inj-01) — **client-side-only filtering** vs. unvalidated back-end; **stacked queries** (`; DROP TABLE`).
- [WEB-LOG-01 · Business Logic](#web-log-01) — the **auto-reseed default-credentials** "safety" feature turned into the attack path.
- [WEB-INJ-06 · SSTI](#web-inj-06) — Twig confirm `{{7*7}}`; **sandbox**-restricted filters; `sort('system')`/`sort('passthru')` RCE.
- [WEB-MTH-01 · Methodology](#web-mth-01) — recon-first, read every clue, triage 403s, pivot on `composer.json`.
- Tools: **dirsearch**, **Burp Suite**, **HackTricks**, **PortSwigger SSTI methodology**, phpMyAdmin (surface).

### Gotchas (in order)
1. Credential guessing (both pages) — all fail. 2. Browser SQLi "keywords detected"; **URL-encoding fails** → front-end-only filter → Burp. 3. SSTI `import`/`registerUndefined…` blocked; **`filter` blocked by the Twig sandbox** (needed ChatGPT to decode the error). 4. Several wrong `sort`/`system` variants before the right one. 5. **Forgot to refresh** when reading the flag file.

### Sources
Source video: <https://youtu.be/eZu9ObdoEtE> · companion note `Injectic_Machine_Notes.docx`.
