<!-- status: done -->
## WEB-TEC-06 · ServiceNow {#web-tec-06}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · ServiceNow. Fingerprint: /navpage.do, glide* JS, service-now.com. Benign proof only.

#### 🔴 **P1** Public widget / ACL data exposure (CVE-2024-4879 class)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** ServiceNow portal reachable.

1. Query list/table APIs and public widgets for records your role shouldn't see.
2. Test the Jelly/template injection CVE class on vulnerable versions with a benign probe.
3. Check /api/now/table/<table> for over-broad reads.

~~~~text
PAYLOAD: /api/now/table/incident?sysparm_limit=1   |   public widget record query
~~~~

**Confirm:** Records return beyond your ACL.  
**Escalate:** Mass record exposure / template-injection RCE per CVE.

#### 🟠 **P2** User & instance enum
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Any access.

1. Enumerate users via the user table / sys_user.
2. Read instance stats and version from /stats.do.
3. Note version for the CVE map.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2024-4879 — ServiceNow Jelly UI-macro template injection → RCE (crit, KEV, ransomware)
7. CHECK: GET /login.do?jvar_page_title=<style><j:jelly...><g:evaluate>gs.addErrorMessage(1337*1337)...; positive when the response renders 1787569 in the output message.
8. RUN: nuclei -id CVE-2024-4879 -u <target>
9. CVE-2024-5217 — ServiceNow incomplete input validation → RCE (crit, KEV)
10. CHECK: the follow-on Jelly payload reading glide.db.user; positive when that string renders in a text/html 200.
11. RUN: nuclei -id CVE-2024-5217 -u <target>
12. CVE-2026-6875 — ServiceNow AI Platform pre-auth JS sandbox escape RCE (crit 9.5)
13. CHECK: /assessment_thanks.do?sysparm_assessable_type=javascript:...; positive on 998001 rendered.
14. RUN: nuclei -id CVE-2026-6875 -u <target>

~~~~text
PAYLOAD: /stats.do   |   /api/now/table/sys_user
~~~~

**Confirm:** User list / version disclosed.  
**Escalate:** Feeds targeted attacks.
