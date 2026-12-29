<!-- status: done -->
## WEB-CLI-07 · DOM-based vulnerabilities & Open Redirect {#web-cli-07}


> **Level** Advanced · **Prereqs** [Source→Sink](#web-fnd-03) · **Goal** trace a client source→sink to DOM XSS / open redirect.  
> **Lab** [PortSwigger Web Security Academy](https://portswigger.net/web-security/dom-based)  
> **🔧 Payload bank** [Open Redirect](#web-hunt-22) · [DOM-Based and Client-Side Attacks](#web-hunt-61)

### At a glance
**Definition:** a family (broader than DOM XSS) where client-side JavaScript takes data from a **source** it doesn't control (the URL, `location`, `document.cookie`, `postMessage`) and passes it to a dangerous **sink**. The sink determines the bug.
**Think of it like:** the lobby's own label-printer taking whatever's on the slip and acting on it — print it as a tag, dial it as a number, or paste it onto the board.
**Maps to:** the slip = a client-controllable source · the printer's action = the sink (write to page, redirect, set cookie).
**Placement:** OWASP **2025 A05 Injection** · DOM XSS **CWE-79** · Open redirect **CWE-601**

### How it works
The **sink** determines the vulnerability:

| Sink | Bug |
|---|---|
| `innerHTML`, `document.write`, `eval` | **DOM XSS** |
| `location`, `location.href` | **Open redirection** |
| cookie APIs | **cookie manipulation** |
| `postMessage` handlers | **web-message vulnerabilities** |
| JSON/JS parsing | **JavaScript / JSON injection** |

### Impact
DOM XSS (session theft, acting as the user), open redirect (phishing, OAuth code theft), cookie manipulation, and client-side logic abuse.

### Where to look
Client-side JS that reads `location`/`document.URL`/`document.cookie`/`postMessage` and writes to a sink; redirect parameters (`?url=`, `?next=`, `?returnTo=`).

### How to find it
Trace each source to its sink (PortSwigger **DOM Invader** helps); supply a probe and follow execution in dev tools. For open redirect, set the redirect parameter to an external domain and see if the app follows it.

### Exploitation SOP
- **DOM XSS:** `results.innerHTML = 'You searched for: ' + search;` → inject `<img src=1 onerror=alert(1)>` in the search field.
- **Open redirect:** `?returnUrl=https://evil.com` → victim is redirected off-site (also used to steal OAuth codes, see [WEB-IAM-02](#web-iam-02)).

**Common sources → sinks (quick reference) [PortSwigger].**
- **Sources** (attacker-controllable): `location` / `location.href` / `.search` / `.hash`, `document.URL`, `document.referrer`, `document.cookie`, `window.name`, `postMessage` data, `localStorage` / `sessionStorage`.
- **XSS sinks:** `innerHTML`, `outerHTML`, `document.write` / `writeln`, `insertAdjacentHTML`, `eval`, `setTimeout` / `setInterval` (string arg), `Function()`, jQuery `$()` / `.html()` / `.append()`.
- **Redirect sinks:** `location`, `location.href` / `.assign()` / `.replace()`, `window.open`.

**Open-redirect filter-bypass payloads [PayloadsAllTheThings].** When a naive filter blocks `http://`, try: `//evil.com` · `https:/evil.com` · `/\evil.com` · `https:evil.com` · `http://target.com@evil.com` · `//evil.com/%2f..` · `/%0d/evil.com` · `?next=//evil.com`.

### Vulnerable vs secure code
```js
// ✅ avoid dangerous sinks; use safe APIs; validate before writing to the DOM
element.textContent = userInput;              // not innerHTML
// redirects: allow-list the target, or use a relative path only
if (isAllowed(target)) location.href = target;
```

### Prevention
Avoid dangerous sinks; encode/validate before writing to the DOM; use safe APIs like `textContent`; validate the origin of web messages; for redirects, allow-list targets (or allow only relative paths).

### Tools, commands & labs
DOM Invader; PortSwigger DOM-based vulnerability and open-redirect labs.

### Interview Q&A
**Q: What is a DOM-based vulnerability?** "Client-side JavaScript reads data from a source it doesn't control — the URL, location, cookies, a web message — and passes it to a dangerous sink. If the sink is `innerHTML` or `eval` it's DOM XSS; if it's `location` it's an open redirect. The server may never see it, so scanners miss it. The fix is to avoid dangerous sinks, use `textContent`, validate before writing, and allow-list redirect targets."

### Revision box
- DOM-based = client-side **source → sink**; the sink picks the bug.
- `innerHTML`/`eval` → DOM XSS (CWE-79); `location` → open redirect (CWE-601).
- Fix: **safe sinks (`textContent`), validate, allow-list redirects, check web-message origin**.

☐ Client JS reads URL/location/cookie/postMessage? ☐ Flows to a dangerous sink? ☐ Redirect param follows an external URL?

### Common mistakes & conflicts
- Treating open redirect as low severity — it enables phishing and OAuth code theft.
- Server-side scanners missing DOM bugs entirely.

### Related topics
[WEB-CLI-01 · XSS](#web-cli-01) · [WEB-IAM-02 · OAuth](#web-iam-02) (redirect_uri / open redirect) · [WEB-CLI-06 · Prototype Pollution](#web-cli-06)

### Sources
Web_Security_Complete_Reference.docx (ch.29 DOM-based & API testing) · AppSec_SUPER_Study_Note.md (§9) · Offensive-Security-Playbook-OneNote-Notes.md (§6.6 Open Redirect)
