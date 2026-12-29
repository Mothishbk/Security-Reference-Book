<!-- status: done -->
## WEB-TEC-02 · GitLab {#web-tec-02}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 3

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · GitLab. Fingerprint: /users/sign_in, gon.* JS, X-Gitlab headers. Benign proof only.

#### 🔴 **P1** Public/internal project & repo exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** GitLab instance reachable.

1. Enumerate public and 'internal' projects via /explore and the API.
2. Check /api/v4/projects?visibility=internal with a basic account.
3. Look for secrets in public repos, CI vars, and snippets.

~~~~text
PAYLOAD: /explore   |   /api/v4/projects   |   /api/v4/snippets
~~~~

**Confirm:** Projects/snippets/CI vars exposed beyond intent.  
**Escalate:** Source + CI secrets → wider compromise.

#### 🔴 **P1** Version → known CVE (pipeline/RCE/account)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Version pinned.

1. Read the version (/help, /api/v4/version with a token, footer).
2. Map to 2024-2026 GitLab CVEs (pipeline abuse, account-takeover-via-reset, path bugs).
3. Validate the behaviour safely.

~~~~text
PAYLOAD: /help  → version → vendor advisory  (e.g. reset/ATO CVE classes)
~~~~

**Confirm:** Version in a vulnerable range + behaviour matches.  
**Escalate:** Pre-auth ATO/RCE per CVE; report.

#### 🟠 **P2** CI/CD & runner abuse
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** You can edit a pipeline.

1. Check .gitlab-ci.yml for injectable variables / unprotected runners.
2. Test whether MR pipelines run with protected secrets.
3. Prove with a benign echo of a non-secret var.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2021-22205 — GitLab CE/EE unauth RCE via ExifTool (crit 10, KEV, ransomware)
7. CHECK: fingerprint the version on /users/sign_in; then the DjVu/ExifTool upload probe. Prove with an OOB canary — do not drop a shell.
8. RUN: nuclei -id CVE-2021-22205 -u <target>
9. CVE-2023-7028 — account takeover via password reset to attacker email (high 7.5, KEV)
10. CHECK: reset accepts a secondary attacker address; positive via an SMTP OOB to your collector.
11. RUN: nuclei -id CVE-2023-7028 -u <target>
12. CVE-2021-22175 — GitLab CI Lint API SSRF (high 8.6, KEV)
13. CHECK: POST /api/v4/ci/lint with an include pointing at an OOB host → HTTP callback.
14. RUN: nuclei -id CVE-2021-22175 -u <target>
15. CVE-2022-2185 — GitLab CE/EE RCE (high 8.8)
16. CHECK: version fingerprint on /users/sign_in; confirm the import/project path benignly.
17. RUN: nuclei -id CVE-2022-2185 -u <target>
18. CVE-2026-85706 / CVE-2026-97229 — recent GitLab arbitrary file read / unauth RCE (crit 10, KEV)
19. CHECK: file-read probe POST /api/v4/projects/1/repository/files/... (positive on local file not present + 400); RCE probe via /api/v4/ci/lint. Confirm version is in range first.
20. RUN: nuclei -id CVE-2026-85706 -u <target> · nuclei -id CVE-2026-97229 -u <target>

~~~~text
PAYLOAD: .gitlab-ci.yml  →  script: echo $CI_JOB_ID
~~~~

**Confirm:** Pipeline runs your job / exposes protected vars.  
**Escalate:** Runner RCE / secret theft.
