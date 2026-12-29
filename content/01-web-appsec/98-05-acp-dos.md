<!-- status: done -->
## WEB-ACP-05 · Application-level DoS {#web-acp-05}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-LOG-07 exceptional conditions](#web-log-07) · [ReDoS bank](#web-hunt-50)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

Resource-exhaustion bugs at the application layer — a single request (or a tiny, low-volume set) that forces disproportionate CPU, memory, disk or time. NOT volumetric flooding.

#### Scope & safety (read first)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Volumetric / network DoS is out of scope on almost every program — no floods, no slowloris, no connection exhaustion, no sustained load. Testing it can get you banned.
2. This page is application-layer amplification: one crafted request that costs the server far more than it costs you. Prove it benignly — measure a response-time or resource delta against your OWN request/account, keep the magnitude small, send it once or twice, and stop the moment you've shown the amplification ratio. Never actually take the target down.
3. Report the ratio and mechanism ("10 KB input → 40 s CPU"), not a sustained outage.

#### 🟠 **P2** ReDoS — catastrophic regex backtracking · H1 #993582 (CS Money)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** user input is matched server-side by a regex (search, email/URL validators, input filters, WAF rules, log parsers).

1. Find a field whose value is validated/searched. Baseline a normal request's response time.
2. Send an input that triggers exponential backtracking and compare the time delta. Step the length up slowly (10 → 20 → 25 chars) and watch time climb super-linearly.
3. Stop as soon as one request takes seconds vs the baseline's milliseconds — that's the proof.

~~~~text
PAYLOAD: evil regex class (a+)+$, (a|aa)+$, (.*a){25} with input like aaaaaaaaaaaaaaaaaaaaaaaa! (no match → forces full backtrack).
~~~~

**Confirm:** one request's latency scales exponentially with a few extra input chars.  
**Escalate:** single-request CPU exhaustion. Prove the time curve, don't sustain it.

#### 🟠 **P2** GraphQL query depth / nesting exhaustion
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a GraphQL endpoint allows deeply nested relations with no depth/complexity limit.

1. Find a self-referential or cyclic relation in the schema (e.g. posts { author { posts { author { … } } } }).
2. Send a modestly nested query (5–6 levels), measure the time/response-size blow-up vs a flat query. Increase depth one level at a time.
3. Stop at the first clear super-linear cost — don't push to an outage.

~~~~text
PAYLOAD: a nested cyclic selection a handful of levels deep.
~~~~

**Confirm:** cost grows disproportionately with each added level; no depth/complexity cap.  
**Escalate:** query-cost DoS; recommend depth + complexity limits.

#### 🟠 **P2** GraphQL alias / batch amplification
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the endpoint accepts aliased duplicate fields or arrayed/batched operations.

1. In one request, alias the same expensive field a modest number of times (a: expensive b: expensive c: …) or send a small batch array.
2. Measure cost vs a single call; confirm it multiplies per alias with no cap.

~~~~text
PAYLOAD: { a: me{id} b: me{id} c: me{id} } — scale the alias count only enough to show linear-with-no-limit growth.
~~~~

**Confirm:** work scales with alias/batch count, unthrottled (also an OTP/brute amplifier).  
**Escalate:** amplification + brute-force multiplier.

#### 🟠 **P2** Decompression / zip bomb on upload or import
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the app accepts a compressed upload (zip, gzip, image, office doc, backup/import) and expands it server-side.

1. Upload a small, highly-compressible file whose expanded size is large (e.g. a few MB that expands to hundreds of MB).
2. Watch for a memory/time spike or an out-of-memory error. Keep the ratio modest — prove expansion-without-limit, not an outage.

~~~~text
PAYLOAD: a zip of highly repetitive data (zeros) with a high compression ratio; or a deeply nested archive (zip-in-zip) if nested extraction happens.
~~~~

**Confirm:** server expands untrusted input with no size/ratio cap.  
**Escalate:** memory exhaustion from a tiny upload. Cross-ref the File-upload page.

#### 🟠 **P2** Entity / parser expansion (billion laughs, quadratic blowup)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the app parses XML/YAML/SVG/office formats that support entities or references.

1. Submit a document with nested entity references (small source, huge expansion), measuring the time/memory delta benignly.
2. Keep the expansion factor low enough to prove amplification without crashing anything.

**Confirm:** the parser expands references with no entity/size limit.  
**Escalate:** parser memory/CPU DoS. Full entity-attack details live on the XXE / input-validation page — this is the resource-exhaustion variant.

#### 🟡 **P3** Unbounded pagination / large-export
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a list/search/export endpoint takes a limit / per_page / page_size / date-range the server honours without a cap.

1. Request a huge page size or an unbounded date range on YOUR own data; measure the response time/size growth.
2. Confirm the server tries to build the full result set (no max cap, no pagination enforced).

~~~~text
PAYLOAD: ?limit=99999999 · ?per_page=1000000 · an all-time date range on an export.
~~~~

**Confirm:** one request forces an unbounded DB/result build.  
**Escalate:** single-request DB/memory exhaustion. Cross-ref the Export/import page.

#### 🟡 **P3** Media-processor bomb (pixel flood / crafted doc)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** uploads are resized, thumbnailed, transcoded or rendered (ImageMagick, libvips, PDF/office renderers, ffmpeg).

1. Upload a file with huge declared dimensions / pathological structure (e.g. a tiny image header claiming enormous width×height).
2. Measure processing time/memory; stop once amplification is clear.

**Confirm:** the processor allocates on attacker-declared size with no guard.  
**Escalate:** processing DoS; often chains to the processor's own CVEs — fingerprint and check find_cves.

#### 🟡 **P3** Hash-collision / deeply-nested JSON
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the app parses attacker-controlled JSON/form maps into a hash table, or parses deeply nested JSON.

1. Send a modest set of keys engineered to collide in the parser's hash, or JSON nested many levels deep; measure parse-time delta.
2. Prove super-linear parse cost; keep input size small.

~~~~text
PAYLOAD: deeply nested [[[[[[[[…]]]]]]]] or many colliding keys in one object.
~~~~

**Confirm:** parse cost is disproportionate to input size.  
**Escalate:** CPU exhaustion at the parser layer.

#### 🟡 **P3** Account-lockout abuse (targeted DoS)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** repeated failed logins lock an account, and lockout is keyed only on the victim's identifier.

1. On YOUR own test account, trigger the lockout threshold with wrong passwords; confirm the account is then unusable to the legitimate user.
2. Note whether an attacker can lock any user at will (a persistent, targeted DoS against real users).

**Confirm:** an unauthenticated attacker can lock out arbitrary accounts.  
**Escalate:** targeted user-DoS. Prove only on your own account.

#### 🟢 **P4** Out of scope — do NOT test
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Network/volumetric floods, slowloris / slow-read, connection exhaustion, sustained high-RPS load, amplification against third parties. These are banned on virtually all programs and provide no accepted finding — skip them entirely.
