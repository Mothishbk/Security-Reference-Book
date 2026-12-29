<!-- status: done -->
## WEB-TEC-15 · Laravel {#web-tec-15}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Laravel (PHP). Fingerprint: laravel_session cookie, /vendor/, X-Powered-By. Benign proof only.

#### 🔴 **P1** Exposed .env / debug (APP_KEY → decrypt/forge)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Laravel app.

1. Check /.env and the Ignition debug page (CVE-2021-3129 class) for the APP_KEY and secrets.
2. If APP_KEY leaks, the signed cookie / encrypted values can be forged.
3. Confirm the leak (don't forge on prod without permission).

~~~~text
PAYLOAD: /.env   |   /_ignition/health-check   |   debug stack trace
~~~~

**Confirm:** APP_KEY / DB creds exposed, or Ignition reachable.  
**Escalate:** RCE (Ignition) / cookie forge; confirm safely.

#### 🟠 **P2** Debug-mode info leak & known CVEs
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** APP_DEBUG=true or version pinned.

1. Trigger an error to read the debug page (routes, env, queries).
2. Map the Laravel version to CVEs.
3. Confirm leak.
4. Version-specific CVEs (confirm with the check — a version match is not proof)
5. Fingerprint Laravel + key packages (Ignition, Livewire), then run each check and report only positives. Prove benignly.
6. CVE-2021-3129 — Laravel + Ignition ≤ 2.5.1 debug-mode RCE (crit 9.8, KEV, ransomware)
7. CHECK: POST /_ignition/execute-solution (needs APP_DEBUG=true); positive on uid=/gid= + Illuminate + 500 — use a benign command.
8. RUN: nuclei -id CVE-2021-3129 -u <target>
9. CVE-2025-54068 — Laravel Livewire v3 remote command execution (crit 9.8, KEV)
10. CHECK: find wire:snapshot=/data-update-uri; POST a component update; confirm via an OOB ?q=<marker> callback.
11. RUN: nuclei -id CVE-2025-54068 -u <target>
12. CVE-2017-16894 — Laravel < 5.5.21 .env information disclosure (high 7.5)
13. CHECK: GET /.env → APP_NAME= + APP_DEBUG= + DB_PASSWORD=. Leaked APP_KEY → cookie decryption / deserialization RCE.
14. RUN: nuclei -id CVE-2017-16894 -u <target>
15. CVE-2026-44262 — Scramble (Laravel API docs) RCE (crit 9.4)
16. CHECK: GET /docs/api.json / /docs/api; time-based positive (duration ≥ 8s). Use a benign sleep marker.
17. RUN: nuclei -id CVE-2026-44262 -u <target>

~~~~text
PAYLOAD: trigger 500 → Whoops/Ignition debug page
~~~~

**Confirm:** Debug page leaks env/routes/secrets.  
**Escalate:** Info leak → further bugs.
