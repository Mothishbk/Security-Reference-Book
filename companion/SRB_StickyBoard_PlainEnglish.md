# Web Security Sticky Board — one note per bug

*One sticky = one whole vulnerability. The **note's colour = its family**. Inside the note: the name + 5 short lines.*

---

## The 5 lines on every note (same order, always)
- **W** — **What** it is (one line)
- **S** — **Spot** it (the tell / how you test)
- **A** — **Attack** (what you type or do)
- **H** — **Harm** (what the attacker gets + who it hits)
- **F** — **Fix**

## Colour = family (which pile it belongs to)
| Colour | Family | How many |
|---|---|---|
| 🟥 Red | **Injection** — your input becomes code/command | 7 |
| 🟦 Blue | **Server-side** — the server is tricked | 8 |
| 🟩 Green | **Client-side** — the victim's browser is hit | 7 |
| 🟨 Yellow | **Identity, Access & API** — who you are / what you can reach | 9 |
| 🟪 Purple | **Logic & Emerging** — the app's rules, and new stuff | 4 |

*(6 families folded to 5 colours: API lives with Identity & Access. Want API as its own colour? You'd need a 6th.)*

## The board
- **Columns = when it's due:** Today · Day 3 · Day 7 · Day 21. Put a note in its due column.
- **Colour = family**, so one glance shows "all my red notes = injection."
- **Drill (10 min/day):** cover the note, read only the **name**, say W S A H F out loud. Can say it → move it one column right. Can't → back to Today.
- **Build:** study one SRB topic, close it, write the note from memory, check this sheet, fix in another pen. ~5 notes/day.

> **The one rule:** cover the note and say it from memory. Reading the wall doesn't count.

---

# 🟥 RED — Injection (7)

**SQL Injection**
- W — your text gets mixed into the database question, so it runs as a command
- S — a single quote `'` errors or changes the page
- A — `' OR 1=1-- -`
- H — read/change the database, log in with no password · hits the **server**
- F — parameterised queries (keep text separate from the query)

**NoSQL Injection**
- W — same as SQLi, but for newer databases like MongoDB
- S — an operator instead of plain text changes the answer
- A — `{"$ne": null}`  (matches anyone)
- H — log in as someone, read data · hits the **server**
- F — check the input is plain text, not an operator

**LDAP Injection**
- W — your text is mixed into a login/directory lookup
- S — a `*` or `)` changes who it finds
- A — `*)(uid=*`
- H — log in with no password, read the directory · hits the **server**
- F — clean out special characters before the lookup

**ORM Injection**
- W — the app's database shortcut still lets your text into the query
- S — odd parameter names change the results
- A — raw SQL slipped into an ORM "raw" call
- H — read/change data (same as SQLi) · hits the **server**
- F — use the ORM's safe binding, never glue text in

**OS Command Injection**
- W — your text is handed to the server's command line
- S — add `;id` → extra output or a delay
- A — `; id`  (or `$(id)`)
- H — run any command on the server — full control · hits the **server**
- F — don't call the shell; pass values safely; allow-list

**SSTI (template injection)**
- W — your text is dropped into a server-side page template
- S — `{{7*7}}` shows `49`
- A — `{{7*7}}`
- H — read server data, often run code · hits the **server**
- F — never put user text inside templates

**XXE (XML external entity)**
- W — an XML file you send makes the server open other files
- S — define an "entity" and see it come back
- A — `<!ENTITY xxe SYSTEM "file:///etc/passwd">`
- H — read server files, reach internal systems · hits the **server**
- F — turn off external entities in the XML reader

# 🟦 BLUE — Server-side (8)

**Path / Directory Traversal**
- W — a filename you give lets you climb to other folders
- S — add `../` and a different file comes back
- A — `../../../../etc/passwd`
- H — read files you shouldn't · hits the **server**
- F — don't build file paths from user text; allow-list

**SSRF (server-side request forgery)**
- W — you give a web address and the server fetches it for you
- S — point it at your own address — the server calls back
- A — `url=http://169.254.169.254/`  (cloud-secrets address)
- H — steal cloud keys, reach internal systems (Capital One) · hits the **server**
- F — allow only known addresses; block internal ones

**File Upload**
- W — the upload lets you send a dangerous file
- S — upload a `.php`/`.svg` and see if it runs
- A — a web shell with a sneaky extension
- H — run code on the server, or XSS other users · hits **server or users**
- F — check type on the server; store where it can't run

**Insecure Deserialization**
- W — the app rebuilds a saved object from data you control
- S — you see a packed blob (`O:` PHP, `rO0` Java, `gASV` pickle)
- A — a crafted gadget-chain object (ysoserial / phpggc)
- H — run code on the server · hits the **server**
- F — don't rebuild untrusted data; sign or whitelist types

**HTTP Host Header**
- W — the app trusts the "which site" (Host) header you send
- S — change Host, see it reflected (e.g. in a reset link)
- A — `Host: evil.com` → poisoned password-reset link
- H — account takeover, cache poisoning · hits **users**
- F — check Host against an allow-list; don't build URLs from it

**HTTP Request Smuggling**
- W — the front and back servers disagree where your request ends
- S — a CL.TE/TE.CL probe shows odd timing/queue effects
- A — a request with conflicting length headers (CL.TE)
- H — hijack others' requests, poison the cache · hits **other users**
- F — make both servers agree; reject confusing lengths

**Web Cache Poisoning**
- W — a bad response gets cached and served to everyone
- S — a header the cache ignores still changes the saved page
- A — inject via an ignored header (`X-Forwarded-Host`)
- H — everyone gets your malicious page · hits **users**
- F — key the cache on all the inputs that matter

**Information Disclosure**
- W — the app leaks things it shouldn't (errors, backups, secrets)
- S — error pages, `/robots.txt`, leftover backups
- A — visit known paths; force an error to spill details
- H — leaked info fuels the next attack · hits the **server**
- F — hide errors, remove backups, turn off debug

# 🟩 GREEN — Client-side (7)

**XSS (cross-site scripting)**
- W — your script runs in another user's browser on the trusted site
- S — type a tag and it shows up / runs
- A — `<script>alert(1)</script>`
- H — steal sessions, act as the victim · hits the **user**
- F — encode output for its spot; add CSP

**CSRF (cross-site request forgery)**
- W — a trap page makes the victim's browser do a real action with their cookie
- S — the action still works with the token removed
- A — a hidden auto-submitting form to the action
- H — actions done as the victim · hits the **user**
- F — anti-CSRF token + SameSite cookies

**Clickjacking**
- W — your real page hidden under a fake one; the victim clicks blind
- S — the site loads inside an iframe
- A — invisible iframe with a decoy button on top
- H — tricked clicks (e.g. delete account) · hits the **user**
- F — block framing (X-Frame-Options / frame-ancestors)

**CORS Misconfiguration**
- W — the site lets other websites read its private responses
- S — it echoes `Origin: evil.com` and allows credentials
- A — evil.com fetches your data and reads it
- H — another site steals your logged-in data · hits the **user**
- F — allow only known sites; never echo origin with credentials

**WebSockets / CSWSH**
- W — a live connection trusts your cookie with no origin check
- S — a connection from another site is accepted
- A — evil.com opens the socket as you
- H — read/send on the channel as the victim · hits the **user**
- F — check Origin + a token when the socket opens

**Prototype Pollution**
- W — sent data sneaks into JavaScript's shared object settings
- S — a `__proto__` key changes how the app behaves
- A — `{"__proto__":{"isAdmin":true}}`
- H — gain rights, crash, sometimes run code · hits **server or client**
- F — block `__proto__`/`constructor` keys; safe merge

**DOM-based & Open Redirect**
- W — page JS puts your input in a dangerous spot / a redirect uses your link
- S — your value reaches the page HTML or the address bar
- A — `?next=//evil.com`  (or a payload into `innerHTML`)
- H — script runs, or victim sent to a fake site · hits the **user**
- F — safe outputs; allow only known redirect targets

# 🟨 YELLOW — Identity, Access & API (9)

**Authentication**
- W — weak login: no limits, leaks who's a user, no MFA
- S — unlimited guesses; "wrong user" vs "wrong password" differ
- A — brute/guess passwords; spot valid users from the message
- H — account takeover · hits **users**
- F — limit + lock, same message for all, MFA, strong hashing

**OAuth 2.0**
- W — "Log in with Google": a return address gets a code that becomes a token
- S — can you change the return address (`redirect_uri`)?
- A — change `redirect_uri` to your site → catch the code
- H — account takeover · hits **users**
- F — exact allowed return addresses + state + PKCE

**Access Control / IDOR**  *(API name: BOLA)*
- W — logged in, but the app never checks the thing is yours
- S — change an id and you see someone else's data
- A — `/orders/1001` → `/orders/1002`
- H — read/change others' data, reach admin · hits **users**
- F — check ownership on the server for every item

**JWT (login token)**
- W — a signed token the server trusts each request
- S — read the token — is the signature actually checked?
- A — `alg:none`, or crack a weak secret, then flip role to admin
- H — become anyone / admin · hits **users**
- F — verify the signature, fix the algorithm, strong secret, short life

**GraphQL**
- W — one flexible API where you shape your own queries
- S — introspection on; some fields skip the permission check
- A — introspect the schema; request data that isn't yours
- H — pull data you shouldn't, skip checks · hits **users/server**
- F — introspection off in prod; check permission per field

**Mass assignment / too much data**  *(API name: BOPLA)*
- W — the API lets you set fields you shouldn't, or returns hidden ones
- S — add an extra field; watch the reply for hidden fields
- A — `{"email":"a@x.com","isAdmin":true}`
- H — self-promote, read private fields · hits **users/server**
- F — allow-list which fields can be set; return only what's needed

**Function-level access**  *(API name: BFLA)*
- W — a normal user can call admin-only API actions
- S — hit an `/admin` route, or swap GET→DELETE, as a normal user
- A — `DELETE /api/users/123` as a non-admin
- H — do admin actions you shouldn't · hits **users/business**
- F — check the role on every action, server-side

**No rate limit / resource abuse**  *(API4)*
- W — the API never limits how much or how big you call
- S — many or huge requests never throttle
- A — fire 10,000 requests; ask for a giant page size
- H — brute-force, big cloud bills, denial of service · hits **business**
- F — rate limits, size/paging caps, timeouts

**Shadow / old APIs**  *(API9)*
- W — old or undocumented API versions are still live
- S — try `/api/v1` when prod is `/api/v3`
- A — call the forgotten `/api/v1/users` that skips new checks
- H — reach weak, unguarded endpoints · hits **server/users**
- F — track every version; retire old ones; same checks everywhere

# 🟪 PURPLE — Logic & Emerging (4)

**Business Logic**
- W — normal requests that break the app's own rules
- S — skip a step, reorder, send a negative/huge number
- A — quantity `-1`; reuse one coupon many times
- H — free stuff, fraud, extra rights · hits the **business**
- F — enforce the rules on the server, not just the screen

**Race Conditions**
- W — two requests at the same moment slip through one check
- S — fire many at once and the limit is beaten
- A — send the same request in parallel (coupon ×10)
- H — spend twice, beat limits · hits the **business**
- F — lock / count on the server / idempotency keys

**Exceptional Conditions / Truncation**
- W — the app breaks on odd inputs (too long, null, overflow)
- S — a huge value or a null byte changes behaviour
- A — a 1000-character password, or `password%00`
- H — slip past checks, weak compare · hits the **server**
- F — check length/format, compare properly, handle errors

**Web LLM Attacks**
- W — the app connects an AI model to data and tools
- S — your input makes the model ignore its rules
- A — "ignore previous instructions…" (prompt injection)
- H — leak data, make the AI take unwanted actions · hits **users/business**
- F — treat AI output as untrusted, limit its tools, human approval for actions

---

## Keep OFF the wall (look up in the SRB)
Feature playbooks (login, cart, upload…), technology pages (Jenkins, WordPress…), recon steps, and the big payload lists — search `tag:AdvWebPentestChecklist`. The wall holds the **35 bugs above**: the things you must explain from memory.
