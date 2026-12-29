<!-- status: done -->
## WEB-TEC-23 · Edge & infra (Spring / Apache / nginx / Tomcat / Citrix / F5 / Exchange) {#web-tec-23}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 0

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Internet-facing servers, app frameworks and edge appliances — the version-CVE RCE/auth-bypass surface. Fingerprint the exact product + version (headers, error pages, favicon hash, /version endpoints), then run each CVE's detection check and report only positives. A version match is not proof — confirm with the check, prove benignly, never run the full exploit on a live target. Many of these are on CISA KEV and used by ransomware, so stay strictly inside program scope. Spring CVE-2022-22965 — Spring4Shell RCE (crit 9.8, KEV, ransomware) CHECK: class.module.classLoader...configFile binding with an OOB canary; positive on the HTTP callback with a User-Agent: Java. Needs Spring MVC on JDK 9+ / Tomcat. RUN: nuclei -id CVE-2022-22965 -u <target> Apache httpd CVE-2021-42013 — Apache 2.4.49/2.4.50 path traversal → RCE (crit 9.8, KEV, ransomware) CHECK: double-encoded traversal /icons/.%%32%65/... to read /etc/passwd; RCE via /cgi-bin/ when mod_cgi is on. Prove with a benign read. RUN: nuclei -id CVE-2021-42013 -u <target> CVE-2021-41773 — Apache 2.4.49 path traversal / RCE (high 7.5, KEV) CHECK: /icons/.%2e/%2e%2e/.../etc/passwd; positive on the root:...:0:0: pattern. RUN: nuclei -id CVE-2021-41773 -u <target> CVE-2021-40438 — Apache ≤ 2.4.48 mod_proxy SSRF (crit 9, KEV) CHECK: GET /?unix:<≈7700 A's>|http://<oob>/; positive on the OOB callback. RUN: nuclei -id CVE-2021-40438 -u <target> nginx CVE-2019-11043 — PHP-FPM behind nginx path-info underflow RCE (crit 9.8, KEV) CHECK: GET /index.php/%0a on nginx+FPM with a vulnerable fastcgi_split_path_info regex; version-gated PHP 7.0–7.3.x. RUN: nuclei -id CVE-2019-11043 -u <target> Misconfig (no CVE): off-by-slash alias traversal (/static../), merge_slashes off, unrestricted location — test for path traversal and internal-proxy access. Apache Tomcat CVE-2025-24813 — Tomcat path-equivalence RCE (crit 9.8, KEV, ransomware) CHECK: PUT /<name>.session then GET /<name>; positive via an OOB DNS canary + 201. Needs writable default servlet + partial-PUT. RUN: nuclei -id CVE-2025-24813 -u <target> CVE-2017-12615 / CVE-2017-12617 — Tomcat PUT JSP RCE (high 8.1, KEV) CHECK: PUT /<rand>.jsp/ (trailing slash) → 201, then GET /<rand>.jsp returns your benign marker. Needs readonly=false. RUN: nuclei -id CVE-2017-12617 -u <target> CVE-2016-8735 — Tomcat JMX RCE (crit 9.8, KEV) CHECK: exposed JmxRemoteLifecycleListener; confirm via an OOB DNS canary. RUN: nuclei -id CVE-2016-8735 -u <target> Also test Ghostcat (CVE-2020-1938) if the AJP connector (:8009) is exposed — file read/include.

Internet-facing servers, app frameworks and edge appliances — the version-CVE RCE/auth-bypass surface. Fingerprint the exact product + version (headers, error pages, favicon hash, /version endpoints), then run each CVE's detection check and report only positives. A version match is not proof — confirm with the check, prove benignly, never run the full exploit on a live target. Many of these are on CISA KEV and used by ransomware, so stay strictly inside program scope.
Spring
 CVE-2022-22965 — Spring4Shell RCE (crit 9.8, KEV, ransomware)
CHECK: class.module.classLoader...configFile binding with an OOB canary; positive on the HTTP callback with a User-Agent: Java. Needs Spring MVC on JDK 9+ / Tomcat.
RUN: nuclei -id CVE-2022-22965 -u <target>
Apache httpd
 CVE-2021-42013 — Apache 2.4.49/2.4.50 path traversal → RCE (crit 9.8, KEV, ransomware)
CHECK: double-encoded traversal /icons/.%%32%65/... to read /etc/passwd; RCE via /cgi-bin/ when mod_cgi is on. Prove with a benign read.
RUN: nuclei -id CVE-2021-42013 -u <target>
 CVE-2021-41773 — Apache 2.4.49 path traversal / RCE (high 7.5, KEV)
CHECK: /icons/.%2e/%2e%2e/.../etc/passwd; positive on the root:...:0:0: pattern.
RUN: nuclei -id CVE-2021-41773 -u <target>
 CVE-2021-40438 — Apache ≤ 2.4.48 mod_proxy SSRF (crit 9, KEV)
CHECK: GET /?unix:<≈7700 A's>|http://<oob>/; positive on the OOB callback.
RUN: nuclei -id CVE-2021-40438 -u <target>
nginx
 CVE-2019-11043 — PHP-FPM behind nginx path-info underflow RCE (crit 9.8, KEV)
CHECK: GET /index.php/%0a on nginx+FPM with a vulnerable fastcgi_split_path_info regex; version-gated PHP 7.0–7.3.x.
RUN: nuclei -id CVE-2019-11043 -u <target>
 Misconfig (no CVE): off-by-slash alias traversal (/static../), merge_slashes off, unrestricted location — test for path traversal and internal-proxy access.
Apache Tomcat
 CVE-2025-24813 — Tomcat path-equivalence RCE (crit 9.8, KEV, ransomware)
CHECK: PUT /<name>.session then GET /<name>; positive via an OOB DNS canary + 201. Needs writable default servlet + partial-PUT.
RUN: nuclei -id CVE-2025-24813 -u <target>
 CVE-2017-12615 / CVE-2017-12617 — Tomcat PUT JSP RCE (high 8.1, KEV)
CHECK: PUT /<rand>.jsp/ (trailing slash) → 201, then GET /<rand>.jsp returns your benign marker. Needs readonly=false.
RUN: nuclei -id CVE-2017-12617 -u <target>
 CVE-2016-8735 — Tomcat JMX RCE (crit 9.8, KEV)
CHECK: exposed JmxRemoteLifecycleListener; confirm via an OOB DNS canary.
RUN: nuclei -id CVE-2016-8735 -u <target>
 Also test Ghostcat (CVE-2020-1938) if the AJP connector (:8009) is exposed — file read/include.
