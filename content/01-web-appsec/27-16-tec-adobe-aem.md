<!-- status: done -->
## WEB-TEC-16 · Adobe AEM {#web-tec-16}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Adobe Experience Manager. Fingerprint: /etc.clientlibs/, /content/, /crx/, /system/console. Benign proof only.

#### 🔴 **P1** Exposed dispatcher bypass & consoles
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** AEM reachable.

1. Probe the classic AEM exposed paths (CRX, Felix console, querybuilder) past the dispatcher.
2. Use dispatcher-bypass tricks (;.css, /.json, ///) to reach blocked paths.
3. Confirm an admin console / sensitive JSON loads.

~~~~text
PAYLOAD: /crx/de   |   /system/console   |   /bin/querybuilder.json   |   /content/x.infinity.json   |   /path;%0a.css
~~~~

**Confirm:** A protected AEM path loads via a bypass.  
**Escalate:** Config/content exposure → RCE paths.

#### 🟠 **P2** User/content enum via querybuilder
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** AEM querybuilder reachable.

1. Use querybuilder to enumerate users and content.
2. Pull profile nodes / credentials references.
3. Confirm over-broad read.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each check and report only positives. Prove benignly. AEM's biggest surface is unauth dispatcher-bypass paths — enumerate those first, then version-CVEs.
6. CVE-2025-49533 — AEM Forms insecure deserialization (crit)
7. CHECK: GET /FormServer/servlet/GetDocumentServlet?serDoc=<gadget> → body contains InvocationTargetException + 200. Use a benign/non-weaponized serialized blob.
8. RUN: nuclei -id CVE-2025-49533 -u <target>
9. CVE-2019-8086 — AEM XXE injection (high 7.5)
10. CHECK: POST /content/{{rand}}.af.internalsubmit.json with a benign external-entity probe → <afData>ABC<afBoundData/> + 200.
11. RUN: nuclei -id CVE-2019-8086 -u <target>
12. CVE-2019-16469 — AEM expression-language injection (high 7.5)
13. CHECK: GET /mnt/overlay/dam/gui/content/assets/metadataeditor.external.html?item=${7*7} → the evaluated product in data-formid.
14. RUN: nuclei -id CVE-2019-16469 -u <target>
15. Enumerate classic AEM dispatcher-bypass paths (/etc.json, /system/console, /crx/de, .../_jcr_content, ;.css/.html selectors) for unauth info disclosure and console access.

~~~~text
PAYLOAD: /bin/querybuilder.json?path=/home/users&p.limit=-1
~~~~

**Confirm:** Users/content enumerable.  
**Escalate:** PII exposure.
