<!-- status: done -->
## WEB-TEC-05 · SharePoint / M365 {#web-tec-05}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · SharePoint & Microsoft 365. Fingerprint: _layouts/, MicrosoftSharePointTeamServices header. Benign proof only.

#### 🔴 **P1** ToolPane / ViewState RCE (CVE-2025 ToolShell class)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** On-prem SharePoint.

1. Pin the version; map to the 2025 ToolPane/ViewState pre-auth RCE chain.
2. Probe /_layouts/15/ToolPane.aspx behaviour with a benign check — do NOT run the public exploit on prod.
3. Confirm version + exposure, report.

~~~~text
PAYLOAD: /_layouts/15/ToolPane.aspx?DisplayMode=Edit  (version-gated CVE)
~~~~

**Confirm:** Version is in the vulnerable range.  
**Escalate:** Pre-auth RCE; confirm safely, report, don't weaponize.

#### 🟠 **P2** Open sites / anonymous links & search
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** SharePoint Online or on-prem.

1. Enumerate site collections and anonymously-shared links.
2. Use SharePoint search to surface documents across sites.
3. Check /_api/web/lists for over-broad reads.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2025-53770 — SharePoint ToolShell unauth RCE (crit 9.8, KEV, ransomware)
7. CHECK: POST /_layouts/15/ToolPane.aspx/?DisplayMode=Edit&a=/ToolPane.aspx; positive on the ToolShell marker + MSOTlPn_DWP.
8. RUN: nuclei -id CVE-2025-53770 -u <target>
9. CVE-2023-29357 — SharePoint authentication bypass (crit 9.8, KEV)
10. CHECK: GET /_api/web/siteusers returns LoginName/Email/IsSiteAdmin unauth.
11. RUN: nuclei -id CVE-2023-29357 -u <target>
12. CVE-2019-0604 — SharePoint XML deserialization RCE (crit 9.8, KEV)
13. CHECK: Picker/ItemPicker payload with an OOB canary → DNS callback.
14. RUN: nuclei -id CVE-2019-0604 -u <target>
15. CVE-2026-55040 — SharePoint JWT authentication bypass (crit 9.1, KEV)
16. CHECK: crafted JWT path; positive on the CVE-2026-55040-VULNERABLE marker.
17. RUN: nuclei -id CVE-2026-55040 -u <target>
18. CVE-2026-58644 — SharePoint WS-Federation BinaryFormatter deserialization RCE (crit 9.8, KEV)
19. CHECK: fingerprint /_trust/default.aspx; confirm the deserialization sink benignly (canary header).
20. RUN: nuclei -id CVE-2026-58644 -u <target>

~~~~text
PAYLOAD: /_api/web/lists   |   /_layouts/15/search.aspx   |   guessable /sites/<name>
~~~~

**Confirm:** Documents/lists readable beyond intent.  
**Escalate:** Data exposure.
