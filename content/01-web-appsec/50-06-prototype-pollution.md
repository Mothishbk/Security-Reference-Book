<!-- status: done -->
## WEB-CLI-06 · Prototype Pollution {#web-cli-06}


> **Level** Advanced · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** pollute Object.prototype to reach XSS/RCE.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/prototype-pollution)  
> **🔧 Payload bank** [Prototype Pollution](#web-hunt-12)

### At a glance
**Definition:** a JavaScript-specific bug: by sending keys such as `__proto__`, the attacker adds or changes properties on the base object prototype, which every object then inherits — quietly changing how the app behaves.
**Think of it like:** editing the master guest template every new record is stamped from, adding "is-VIP = true", so every guest created afterward inherits VIP.
**Maps to:** the master template = `Object.prototype` · editing it = injecting `__proto__` so every object inherits the attacker's properties.
**Placement:** OWASP **2025 A05 Injection / A08** · **CWE-1321**

### How it works
Unsafe merging or cloning of user-controlled JSON into an object lets `__proto__` (or `constructor.prototype`) reach the prototype, e.g. `{"__proto__":{"isAdmin":true}}`.

### Impact
Client-side: often DOM XSS. Server-side (Node.js): denial of service, privilege changes, or RCE — depending on the "gadget" present.

### Where to look
JSON bodies, query strings and URL fragments that are merged/cloned into objects; config-merge code.

### How to find it
Send `__proto__` properties in JSON/query/fragment and check whether a global default property changed. On the client, PortSwigger's **DOM Invader** finds pollution sources and sinks.

### Exploitation SOP
| # | Payload | Effect |
|---|---|---|
| 1 | `{"__proto__":{"polluted":"yes"}}` | does a fresh object now have `polluted`? confirms pollution |
| 2 | `{"__proto__":{"isAdmin":true}}` | every object inherits `isAdmin` |
| 3 | pollute a property a later gadget reads | client → inject a script source (DOM XSS); server → config value → escalation/RCE |

**Injection vectors & payload shapes [PayloadsAllTheThings].**
- **JSON body:** `{"__proto__":{"evilProperty":"x"}}` · `{"constructor":{"prototype":{"evilProperty":"x"}}}` (when `__proto__` is stripped).
- **URL / query / hash:** `?__proto__[admin]=1` · `#__proto__[onerror]=alert(1)&__proto__[src]=1` · `a[constructor][prototype][onerror]=alert(1)` — client-side PP straight from the fragment.
- **Confirm fast:** set a weird key, then read `({}).evilProperty` (or `Object.prototype.evilProperty`) in the console — if it's there, it polluted.
- **Gadgets turn pollution into impact:** client-side, pollute a property a sink later reads (`src`, `onerror`, a sanitizer's config) → DOM XSS or sanitizer bypass; server-side (SSPP), pollute Node internals (`NODE_OPTIONS`, a template engine's `escapeFunction`) → RCE (e.g. Kibana CVE-2019-7609, EJS gadgets). Find gadgets with **pp-finder** or the BlackFan / yuske gadget catalogues.

### Vulnerable vs secure code
```js
// ✅ reject dangerous keys; use null-prototype objects; freeze the prototype
if (['__proto__','constructor','prototype'].includes(key)) continue;
const data = Object.create(null);     // or a Map
Object.freeze(Object.prototype);
```

### Prevention
Sanitise keys (`__proto__`, `constructor`, `prototype`) when merging JSON; use `Object.create(null)` or `Map`; `Object.freeze(Object.prototype)`; use safe merge libraries; keep libraries patched.

### Tools, commands & labs
DOM Invader; PortSwigger prototype-pollution labs.

### Interview Q&A
**Q: What is prototype pollution?** "In JavaScript, a careless merge of attacker JSON lets `__proto__` reach the shared object prototype, so `{\"__proto__\":{\"isAdmin\":true}}` makes every object inherit `isAdmin`. Client-side it leads to DOM XSS; server-side to privilege escalation, DoS or RCE via a gadget. The fix is to reject `__proto__`/`constructor`/`prototype` keys, use null-prototype objects or `Map`, and freeze the prototype."

### Revision box
- Prototype pollution = `__proto__` poisons `Object.prototype`; every object inherits it (CWE-1321).
- Client → DOM XSS; server → escalation/DoS/RCE (needs a gadget).
- Fix: **block dangerous keys, `Object.create(null)`/`Map`, freeze prototype, patch libs**.

☐ Does `__proto__` injection stick? ☐ A gadget turns it into XSS/escalation/RCE? ☐ Dangerous keys blocked?

### Common mistakes & conflicts
- Deep-merging user JSON without key sanitisation.
- Thinking it's "only client-side" — Node.js gadgets reach RCE.

### Related topics
[WEB-CLI-01 · XSS](#web-cli-01) (client-side outcome) · [WEB-SRV-04 · Deserialization](#web-srv-04) · [WEB-CLI-07 · DOM-based](#web-cli-07)

### Sources
Web_Security_Complete_Reference.docx (ch.26) · Web_Security_SUPER_Study_Note.md (§23) · AppSec_SUPER_Study_Note.md (§18 #23) · Web_Security_Cheat_Sheet.md (#23) · [PayloadsAllTheThings] *Prototype Pollution* (JSON/URL/hash vectors, `constructor.prototype` bypass, client/server gadgets, pp-finder)
