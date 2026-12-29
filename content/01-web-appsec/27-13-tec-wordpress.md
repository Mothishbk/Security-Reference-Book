<!-- status: done -->
## WEB-TEC-13 · WordPress {#web-tec-13}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 3

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · WordPress. Fingerprint: /wp-content/, /wp-json/, wp-login.php. Benign proof only.

#### 🔴 **P1** Vulnerable plugin/theme CVE
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** WP detected.

1. Enumerate plugins/themes & versions (/wp-content/plugins/*/readme.txt, wpscan).
2. Map each to CVEs (auth-bypass, SQLi, arbitrary upload, LFI — the usual plugin bugs).
3. Validate the specific plugin bug benignly.

~~~~text
PAYLOAD: wpscan --url TARGET --enumerate vp,vt   |   /wp-content/plugins/<p>/readme.txt
~~~~

**Confirm:** A plugin/theme is in a vulnerable version range.  
**Escalate:** Plugin RCE/SQLi/ATO; confirm safely.

#### 🟠 **P2** User enum & REST exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** wp-json reachable.

1. Enumerate users via /wp-json/wp/v2/users and ?author=1.
2. Check xmlrpc.php for amplification/brute and pingback SSRF.
3. Confirm user list / SSRF.

~~~~text
PAYLOAD: /wp-json/wp/v2/users   |   /?author=1   |   /xmlrpc.php (system.multicall)
~~~~

**Confirm:** Users enumerated / xmlrpc abusable.  
**Escalate:** Brute/SSRF → ATO.

#### 🟠 **P2** Config & backup leakage
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Any WP host.

1. Check wp-config backups, debug.log, /wp-content/uploads for sensitive files.
2. Check db backups and exposed /wp-content/debug.log.
3. Confirm retrieval.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint core and every plugin/theme version, then run each check and report only positives. Prove benignly. WordPress has 150+ tracked CVEs — plugins are the usual way in, so enumerate them first.
6. CVE-2016-10033 — WordPress PHPMailer < 5.2.18 RCE (crit 9.8, KEV, ransomware)
7. CHECK: /?author=1 + POST /wp-login.php?action=lostpassword sendmail-arg injection; confirm benignly via the lostpassword flow + OOB.
8. RUN: nuclei -id CVE-2016-10033 -u <target>
9. CVE-2026-63030 — WordPress Core 6.9–7.0.1 pre-auth batch-route confusion (crit 9.8, KEV)
10. CHECK: POST /?rest_route=/batch/v1; positive on parse_path_failed + block_cannot_read + rest_batch_not_allowed + 207.
11. RUN: nuclei -id CVE-2026-63030 -u <target>
12. CVE-2026-87902 — WordPress Core PHP template path traversal (crit 9.2, KEV)
13. CHECK: POST /?page_id={id}&pagename=templates%2F..%2F..%2Fwp-includes%2Ftheme-compat%2Ffooter → footer/opml markers.
14. RUN: nuclei -id CVE-2026-87902 -u <target>
15. CVE-2022-21661 — WordPress < 5.8.3 SQL injection (high 7.5)
16. CHECK: POST /wp-admin/admin-ajax.php crafted WP_Query; positive on WordPress database error: in body.
17. RUN: nuclei -id CVE-2022-21661 -u <target>
18. Enumerate plugins/themes and version-match each (WPScan / nuclei wordpress tags) — most WP RCE/arbitrary-upload lives in plugins (e.g. Keydatas CVE-2024-6220 arbitrary file upload).

~~~~text
PAYLOAD: /wp-config.php.bak   |   /wp-content/debug.log
~~~~

**Confirm:** Config/backup/log retrievable.  
**Escalate:** DB creds → full compromise.
