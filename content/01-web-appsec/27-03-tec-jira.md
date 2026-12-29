<!-- status: done -->
## WEB-TEC-03 · Jira {#web-tec-03}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Atlassian Jira. Fingerprint: /secure/Dashboard.jspa, /rest/api/2/, X-AREQUESTID. Benign proof only.

#### 🔴 **P1** Unauth dashboards/filters/users (CVE-2019-3403 class + modern)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Jira reachable.

1. Hit public REST endpoints for users, dashboards, filters, projects.
2. Check /rest/api/2/user/picker and /rest/api/2/dashboard for anon reads.
3. Map the version to Jira CVEs (SSRF, info-leak, path).

~~~~text
PAYLOAD: /rest/api/2/user/picker?query=.   |   /rest/api/2/dashboard   |   /secure/popups/UserPickerBrowser.jspa
~~~~

**Confirm:** Users/dashboards/filters readable unauthenticated.  
**Escalate:** User enum + info leak → targeted attacks.

#### 🟠 **P2** Service-desk signup & SSRF
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Jira Service Management / gadgets.

1. Check open customer signup to reach internal portals.
2. Test known Jira gadget/SSRF CVE classes with a benign OOB.
3. Confirm reach.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2019-11581 — Jira Server/DC SSTI → RCE (crit 9.8, KEV, ransomware)
7. CHECK: GET /secure/ContactAdministrators!default.jspa returns the contact form and the form is configured; confirm SSTI benignly.
8. RUN: nuclei -id CVE-2019-11581 -u <target>
9. CVE-2026-21589 — Atlassian Jira/Confluence/Bitbucket pre-auth arbitrary file read (crit 9.8, KEV)
10. CHECK: GET /download/resources/...::..::WEB-INF::web.xml → body contains <web-app/<urlrewrite + 200.
11. RUN: nuclei -id CVE-2026-21589 -u <target>
12. CVE-2022-0540 — Jira Seraph authentication bypass (crit 9.8)
13. CHECK: reach /InsightPluginShowGeneralConfiguration.jspa (or WBSGantt) unauth → General Insight Configuration + 200.
14. RUN: nuclei -id CVE-2022-0540 -u <target>
15. CVE-2019-8442 — Jira LFI / WEB-INF disclosure (high 7.5)
16. CHECK: GET /s/{{rand}}/_/WEB-INF/classes/META-INF/maven/com.atlassian.jira/.../pom.xml → groupId string + 200.
17. RUN: nuclei -id CVE-2019-8442 -u <target>
18. CVE-2017-5983 — Jira Workflow Designer XXE → RCE (crit 9.8)
19. CHECK: POST /plugins/servlet/jwd/amf/ with a benign OOB entity → HTTP callback.
20. RUN: nuclei -id CVE-2017-5983 -u <target>

~~~~text
PAYLOAD: /servicedesk/customer/portal/  signup   |   gadget SSRF OOB
~~~~

**Confirm:** Open signup or SSRF OOB fires.  
**Escalate:** Internal access / SSRF.
