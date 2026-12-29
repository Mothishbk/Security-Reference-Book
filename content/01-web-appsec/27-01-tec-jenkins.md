<!-- status: done -->
## WEB-TEC-01 · Jenkins {#web-tec-01}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 3

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Jenkins CI. Fingerprint: X-Jenkins header, :8080, /login 'Jenkins' title. Benign proof only.

#### 🔴 **P1** Unauth access & user enum
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Jenkins reachable.

1. Hit / and /asynchPeople/ unauthenticated; check if the dashboard/job list loads.
2. Enumerate users via /asynchPeople/ or /user/<name>/.
3. Check /whoAmI/ for your effective permissions.

~~~~text
PAYLOAD: /asynchPeople/   |   /whoAmI/api/json   |   /user/admin/
~~~~

**Confirm:** Dashboard/jobs/users visible without login.  
**Escalate:** Anonymous read → job configs/secrets.

#### 🔴 **P1** Script console / CLI RCE
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** You have (or anon has) Overall/Administer.

1. Check /script (Groovy console) — a benign println proves eval.
2. Check the Jenkins CLI endpoint for pre-auth deserialization CVEs for the running version.
3. Confirm with a harmless command; do not weaponize on prod.

~~~~text
PAYLOAD: /script  →  println 'id'.execute().text   |   /cli?remoting=false (version-dep CVE)
~~~~

**Confirm:** Groovy console or CLI executes a benign command.  
**Escalate:** RCE → full CI compromise; report, don't exploit further.

#### 🟠 **P2** Build-secret & config exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Any read access.

1. Read job config.xml and credentials references.
2. Check /env-vars.html, workspace artifacts, and build logs for secrets.
3. Check for the arbitrary-file-read CVE class on the version.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2024-23897 — Jenkins < 2.441 arbitrary file read (high, KEV, ransomware)
7. CHECK: CLI arg-expansion read; positive when the response contains No such agent ".
8. RUN: nuclei -id CVE-2024-23897 -u <target>
9. CVE-2018-1000861 — Jenkins remote command injection (crit 9.8, KEV)
10. CHECK: GET /securityRealm/user/admin/descriptorByName/...CpsFlowDefinition/checkScriptCompile?value=@GrabConfig(...); positive on package#vulntest + 200.
11. RUN: nuclei -id CVE-2018-1000861 -u <target>
12. CVE-2017-1000353 — Jenkins CLI Java deserialization (crit 9.8, KEV)
13. CHECK: CLI deserialization gadget with an OOB DNS canary; positive on the interactsh DNS hit.
14. RUN: nuclei -id CVE-2017-1000353 -u <target>
15. CVE-2019-1003000 — Script Security Plugin ≤1.49 sandbox bypass (high 8.8)
16. CHECK: checkScript?sandbox=true with an OOB canary → DNS/HTTP callback.
17. RUN: nuclei -id CVE-2019-1003000 -u <target>
18. CVE-2016-9299 — Jenkins CLI HTTP Java deserialization (crit 9.8)
19. CHECK: response contains hudson.remoting.UserRequest + OOB DNS.
20. RUN: nuclei -id CVE-2016-9299 -u <target>

~~~~text
PAYLOAD: /job/<name>/config.xml   |   /credentials/   |   build log secrets
~~~~

**Confirm:** Secrets/credentials readable.  
**Escalate:** Leaked creds → lateral movement.
