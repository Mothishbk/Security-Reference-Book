<!-- status: done -->
## WEB-FXN-15 · Search {#web-fxn-15}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-INJ-01](#web-inj-01) · **🔧 Payload bank** [→01](#web-hunt-01) · [→03](#web-hunt-03) · **Checks** 11 (4×P1, 4×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Feature · search & filters — comprehensive, step-by-step. Benign proof only. Tooling: Burp (Proxy/Repeater/Comparer).

### Checks (priority order)

#### 🔴 **P1** SQLi / NoSQLi in the query
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** search hits a DB.

1. Inject a single quote into q and each filter; look for a 500/DB error.
2. No error? Use a boolean oracle (result-count flips) then a time oracle.
3. Switch the body form→JSON and inject NoSQL operators.

~~~~text
PAYLOAD: q=x' OR SLEEP(5)-- - · {"q":{"$ne":null}}
~~~~

**Confirm:** error, boolean/time oracle, or operator effect tracks your payload.  
**Escalate:** data extraction / auth bypass (prove benignly, stop).

#### 🟠 **P2** Reflected XSS in the query echo
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the query is echoed back ("results for X").

1. Submit a benign marker and view-source to see the exact reflection context (HTML / attribute / JS).
2. Break that context with the matching payload.

~~~~text
PAYLOAD: q="><svg onload=alert(1)> · attribute: q=" autofocus onfocus=alert(1) x="
~~~~

**Confirm:** the script executes in the results page.  
**Escalate:** reflected XSS.

#### 🔴 **P1** Search returns cross-user / restricted data
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** search spans a shared index.

1. Search for another user's/tenant's records, admin-only items, and soft-deleted/draft content.
2. Probe whether results are actually scope-filtered per document.

~~~~text
PAYLOAD: q=<other-user-email> · status:draft · internal:true
~~~~

**Confirm:** results include data you shouldn't see.  
**Escalate:** cross-user/tenant leak.

#### 🟠 **P2** SSTI / expression injection in the query
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the query feeds a template/expression engine (e.g. reflected into a rendered title or an export).

1. Send an arithmetic template probe; check results and any export for an evaluated value.
2. Fingerprint the engine by which syntax evaluates.

~~~~text
PAYLOAD: q=${7*7} · q={{7*7}} · q=#{7*7}
~~~~

**Confirm:** 49 renders (the engine evaluated input).  
**Escalate:** SSTI → RCE (prove at the arithmetic marker).

#### 🟠 **P2** Elasticsearch / Lucene / query-DSL injection
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a Lucene/Elasticsearch backend parses the query string.

1. Inject Lucene operators and ES query-string syntax; check whether field access widens.
2. If a raw DSL endpoint is exposed, try a crafted _search body.

~~~~text
PAYLOAD: q=*:* · q=_exists_:password · {"query":{"match_all":{}}}
~~~~

**Confirm:** query operators alter scope or expose fields.  
**Escalate:** data exposure.

#### 🟡 **P3** ReDoS / resource exhaustion
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** search accepts regex or heavy wildcards.

1. Send a catastrophic-backtracking regex or a leading-wildcard query; measure response time (small, benign).
2. Compare against a normal query's timing to prove the blow-up.

~~~~text
PAYLOAD: q=/(a+)+$/ · q=*a (leading wildcard)
~~~~

**Confirm:** a single query causes disproportionate load/latency.  
**Escalate:** DoS — prove gently, stay authorized.

#### 🟠 **P2** IDOR via search filters / facets
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** filters take ids (user_id, org_id).

1. Set a filter to another user's/org's id.
2. Confirm out-of-scope results return.

~~~~text
PAYLOAD: ?user_id=<B> · ?org=<OTHER>
~~~~

**Confirm:** the filter returns another scope's data.  
**Escalate:** cross-user leak.

#### 🟡 **P3** Autocomplete / suggest enumeration
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** a type-ahead endpoint returns matches as you type.

1. Feed partial strings (a, b, …) to enumerate users/emails/private objects.
2. Confirm it surfaces non-public entities.

~~~~text
PAYLOAD: /suggest?q=a → user emails?
~~~~

**Confirm:** autocomplete enumerates private data.  
**Escalate:** enumeration / PII.

#### Named exploit chains (disclosed reports)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Real chains from disclosed HackerOne reports. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** Reflected / stored XSS in search (incl. parameter pollution) · H1 #1632119 (Glassdoor) · #1537149 (Automattic)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the query term (or a polluted duplicate param) reflects into the results page.

1. Put a marked payload in the search term; try duplicate params to dodge filters.

~~~~text
PAYLOAD: "><svg/onload=prompt(1)> · ?q=x&q=<payload>
~~~~

**Confirm:** it executes in the results page.  
**Impact:** reflected/stored XSS.

#### 🔴 **P1** SQLi in search · H1 #1893800 (HackerOne CVE search) · #381758 (DoD)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the term hits a string-built query.

1. Add a single quote for an error, then a boolean oracle that flips result counts.

~~~~text
PAYLOAD: ' · /**/AND/**/'1%'='1 (returns) vs /**/AND/**/'1%'='0 (empty)
~~~~

**Confirm:** the boolean oracle changes results / an error appears. Prove and stop.  
**Impact:** SQLi → data.
