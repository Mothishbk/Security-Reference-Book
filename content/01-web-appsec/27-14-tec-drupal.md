<!-- status: done -->
## WEB-TEC-14 · Drupal {#web-tec-14}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Drupal. Fingerprint: /sites/default/, X-Generator: Drupal, /core/. Benign proof only.

#### 🔴 **P1** Drupalgeddon-class & known CVEs
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Drupal version pinned.

1. Pin the core version (/CHANGELOG.txt, headers).
2. Map to SA-CORE CVEs (RCE/SQLi classes).
3. Validate benignly; don't run public RCE on prod.

~~~~text
PAYLOAD: /CHANGELOG.txt → version → SA-CORE advisory
~~~~

**Confirm:** Vulnerable core/module version confirmed.  
**Escalate:** Pre-auth RCE/SQLi; confirm safely.

#### 🟠 **P2** Module enum & JSON:API exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Drupal reachable.

1. Enumerate modules and check JSON:API (/jsonapi) for over-broad reads.
2. Check user enum via /user/<id> and REST.
3. Confirm exposure.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint the exact version, then run each CVE's detection check and report only what returns the positive result. Prove benignly; do not run the full exploit on a live target.
6. CVE-2018-7600 — Drupalgeddon2 unauth RCE (crit 9.8, KEV, ransomware)
7. CHECK: POST /user/register?element_parents=account/mail/%23value&ajax_form=1&_wrapper_format=drupal_ajax with a benign command marker (not a passwd dump on prod).
8. RUN: nuclei -id CVE-2018-7600 -u <target>
9. CVE-2018-7602 — Drupalgeddon3 authenticated RCE (crit 9.8, KEV)
10. CHECK: the #post_render form-cancel chain; positive on the benign POC marker.
11. RUN: nuclei -id CVE-2018-7602 -u <target>
12. CVE-2019-6340 — Drupal core REST RCE (high 8.1, KEV)
13. CHECK: POST /node/1?_format=hal_json with a crafted field; positive on uid=/gid= output.
14. RUN: nuclei -id CVE-2019-6340 -u <target>
15. CVE-2026-9082 — Drupal core anonymous SQLi via PostgreSQL entity query (crit 9.8, KEV)
16. CHECK: a crafted /jsonapi/node/<bundle> condition filter using the IN operator with a backtick in the value key → HTTP 500 with SQLSTATE[HY in the body.
17. RUN: nuclei -id CVE-2026-9082 -u <target>
18. CVE-2014-3704 — Drupalgeddon SQLi (high 7.5)
19. CHECK: POST /?q=node&destination=node injection; positive on PDOException + 500.
20. RUN: nuclei -id CVE-2014-3704 -u <target>
21. Also enumerate contrib modules (/sites/all/modules/) — module LFI/RCE (e.g. avatar_uploader CVE-2018-9205) is common.

~~~~text
PAYLOAD: /jsonapi/node/article   |   /user/1
~~~~

**Confirm:** Nodes/users readable beyond intent.  
**Escalate:** Data exposure.
