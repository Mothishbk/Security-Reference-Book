<!-- status: done -->
## WEB-TEC-04 · Confluence {#web-tec-04}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Atlassian Confluence. Fingerprint: /wiki, Confluence footer, /rest/api. Benign proof only.

#### 🔴 **P1** OGNL / template RCE (CVE-2021-26084, 2022-26134, 2023-22527 class)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Confluence version pinned.

1. Pin the version and map to the OGNL-injection pre-auth RCE CVEs.
2. Probe the injection point with a benign arithmetic/OGNL marker — NOT the public RCE on prod.
3. Confirm version + marker, report.

~~~~text
PAYLOAD: OGNL marker (e.g. ${7*7} style on the vulnerable param)  (version-gated)
~~~~

**Confirm:** Version vulnerable + marker evaluates.  
**Escalate:** Pre-auth RCE; confirm safely, report.

#### 🟠 **P2** Anonymous spaces & REST
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Any access.

1. Enumerate anonymously-readable spaces and pages via REST.
2. Search for secrets in pages/attachments.
3. Confirm over-broad anon access.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2022-26134 — Confluence OGNL injection → unauth RCE (crit 9.8, KEV, ransomware)
7. CHECK: OGNL in the URI running a benign nslookup <oob>; positive on the DNS callback / X-Cmd-Response header.
8. RUN: nuclei -id CVE-2022-26134 -u <target>
9. CVE-2023-22527 — Confluence template injection → RCE (crit 9.8, KEV)
10. CHECK: POST /template/aui/text-inline.vm with a benign expression; positive on empty{name=.
11. RUN: nuclei -id CVE-2023-22527 -u <target>
12. CVE-2023-22515 — Confluence broken access → admin creation (crit 9.8, KEV)
13. CHECK: /server-info.action?...setupComplete=0 re-opens setup → create-admin page reachable.
14. RUN: nuclei -id CVE-2023-22515 -u <target>
15. CVE-2023-22518 — Confluence improper authorization (crit 9.8, KEV)
16. CHECK: POST /json/setup-restore.action → 200 with The zip file did not contain an entry / exportDescriptor.properties.
17. RUN: nuclei -id CVE-2023-22518 -u <target>
18. CVE-2021-26084 — Confluence OGNL pre-auth RCE (crit 9.8, KEV)
19. CHECK: OGNL in a template param; positive on value="aaaa{140592=null}.
20. RUN: nuclei -id CVE-2021-26084 -u <target>
21. CVE-2019-3396 — Confluence Widget Connector path traversal (crit 9.8, KEV)
22. CHECK: POST /rest/tinymce/1/macro/preview → contextConfigLocation + 200.
23. RUN: nuclei -id CVE-2019-3396 -u <target>

~~~~text
PAYLOAD: /rest/api/space   |   /rest/api/content/search?cql=...
~~~~

**Confirm:** Spaces/pages readable anonymously.  
**Escalate:** Data exposure.
