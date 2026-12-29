<!-- status: done -->
## WEB-MTH-02 · The Hacking Phases — Web-App → Root (Field Book) {#web-mth-02}


> **Level** Intermediate · **Prereqs** [WSTG method](#web-mth-01) · **Goal** take a web foothold to root through the 7 phases.

### At a glance
A **reusable, engagement-grade method** for taking a web app to root, organised by the standard pentest phases. It is the "learn-first" companion to the per-topic *Exploitation SOP* sections and to [SOP / Engagement Mode](#web-mode-sop).
**The one question, asked in every phase:** *"Who is trusted here, and do I control what they trust?"* Find the trust gap, take the **cheapest, most reversible** step through it, **confirm**, then repeat as the new identity.
**The one lesson:** trust too soon = owned. **Phases 1–4 are a spiral** — you re-run them at every privilege boundary (each new identity reads different files).

### Where this fits
Our **adopted web-app standard is OWASP WSTG** — see [WEB-MTH-01](#web-mth-01). That page is how you test a web app. **This page is the companion for taking a whole box to root** (web foothold → shell → privilege escalation), organised by the classic attacker phases.

### Framework alignment (why these phases)
The phases below are the industry-standard lifecycle. They line up across every common framework, so the same run works whether your report must cite WSTG, NIST, PTES or the EC-Council model:

| This Field Book | NIST SP 800-115 | PTES | EC-Council |
|---|---|---|---|
| 1 Information Gathering | Planning / Discovery | Intelligence Gathering | Reconnaissance |
| 2 Scanning & Enumeration | Discovery | Vuln Analysis | Scanning |
| 3 Gaining Access | Attack | Exploitation | Gaining Access |
| 4 Privilege Escalation | Attack (loop → Discovery) | Post-Exploitation | Maintaining/Escalation |
| 5 Maintaining Access | Attack | Post-Exploitation | Maintaining Access |
| 6 Covering Tracks | — (reporting-adjacent) | Post-Exploitation | Clearing Tracks |
| 7 Reporting | Reporting | Reporting | Reporting |

**Your course's structures (these phases map onto all of them):**
- **OWASP WSTG — web-app pentest** (the 8-step loop in [WEB-MTH-01](#web-mth-01)): *Permission → Recon → Map → Scan → Test → Prove → Report → Retest.* Cite this for *"pentest a URL / web app."*
- **CEH five phases of hacking:** *Reconnaissance → Scanning → Gaining Access → Maintaining Access → Covering Tracks.* Cite this for *"the phases of hacking."*
- **Network pentest:** *scope → recon → scan → exploit → privilege escalation → report → retest.*
- **10-stage testing methodology (Cybersecurity cheat sheet):** Target scoping → Information gathering → Target discovery → Enumerating targets → Vulnerability mapping → Social engineering → Target exploitation → Privilege escalation → Maintaining access → Documentation & reporting.
- **Named methodologies to cite:** NIST SP 800-115 (its three methods: *Testing · Examination · Interviewing*) · PTES · OWASP WSTG · **OSSTMM** (defines the "rav" score) · PCI pentest guidance · Stuttard & Pinto (*Web App Hacker's Handbook*).

> **⚠ Authorised-test caveat (your course's rule):** in an authorised engagement you **do not "cover tracks"** — that would destroy the client's evidence. Phase 6 below is therefore *clean up and document*, never hide; anti-forensics is performed **only if explicitly in scope** (a red-team detection test), and then to measure whether the SOC caught it.

> **Authorization only.** Every technique here is for systems you own or are explicitly authorised to test, within scope. Prefer least-destructive proof; never exfiltrate real sensitive data — `id` output, a hostname or a file listing is enough.

### Why the phases come in this order
No phase appears out of nowhere — **each one needs what the last one produced:** recon *names the inputs you control* → scanning *uses those inputs to decide which flaw is present* → gaining access *turns that flaw into a shell* → privilege escalation *re-runs recon as the new user, because a new identity can read new files* → and you spiral back until you reach root. Maintaining access, cleanup and reporting then close the engagement safely.

### Phase 1 · Information Gathering (Reconnaissance)
**Objective:** map the attack surface; name every input you control and what it feeds. *A recon detail noted now (e.g. key-only SSH) often pays off hops later.*
```bash
nmap -sC -sV -p- -T4 -oA full_tcp <target>      # all 65535 TCP, scripts+versions
nmap -sU --top-ports 200 -oA top_udp <target>   # capped UDP sweep
```
For every web service: list endpoints/params/methods; **read the client-side JS** for the request shape and any hardcoded secrets/keys; note the stack (server header, framework, error style).
☐ Full TCP + UDP map saved (`-oA`) ☐ Each service noted (HTTP = entry, SSH = pivot) ☐ Endpoints/params/methods + client JS read ☐ Stack identified

### Phase 2 · Scanning & Enumeration
**Objective:** learn how the surface behaves and decide **which flaw class** is present — cheapest-first. **Baseline first, then let the signal pick the flaw — don't guess.**
Baseline a known-good input and capture the normal response; diff malformed inputs; watch whether input is **echoed**, **used as a filename**, or **reflected in an error**.
☐ Baseline captured ☐ Input behaviour classified ☐ Flaw class named + cheapest probe chosen (table below)

### Phase 3 · Gaining Access (Exploitation)
**Objective:** turn the flaw into code execution or a data read, and **prove it with a benign oracle** (`id`/`whoami`), never loot.
- Break out of the sink; handle quirks: an appended suffix → end with `#`; output swallowed on non-zero exit → end on a zero-exit command (`; true #`).
- **Encoding is transport only:** a value in an `x-www-form-urlencoded` body must percent-encode structural (`& = + %`) and shell (`; space # | $` newline) bytes; the server decodes before the shell. Don't hand-encode — write the raw command and let the tool encode: `curl --data-urlencode "param=<RAW>" …` or Burp Repeater.
☐ Breakout confirmed, quirks handled ☐ Execution/read proven with a benign oracle ☐ Foothold identity noted

### Phase 4 · Privilege Escalation (repeat per boundary)
**Objective:** move to a higher identity. **New user = new scan** — re-enumerate, find the *intended door*, adapt delivery to constraints. Don't brute force.
Enumerate as each identity: `id` · `sudo -l` · `groups` · home dir + dotfiles + shell history · notes/README · `find / -perm -4000 -type f 2>/dev/null` (SUID) · `systemctl list-timers`, `/etc/cron*` · app source & configs for secrets.
☐ Re-enumerated as new user ☐ Intended door found (derived creds / writable job / SUID / sudo) ☐ Delivery adapted (PTY, auto-answer, suffix) ☐ New privilege proven with `id`; loop if not root

### Phase 5 · Maintaining Access (Persistence)
**Objective:** keep reliable access for the test — **authorised, minimal, documented, removable**. Never a public backdoor. Least-intrusive the scope allows: a revocable key in `~/.ssh/authorized_keys`; a recorded SUID shell copy; a scheduled task only if persistence is in scope.
☐ Method within scope ☐ Each artifact recorded (path, type, time) ☐ Removal planned for close-out

### Phase 6 · Covering Tracks (the ethical way)
**Objective:** leave the host as you found it and understand what your actions left behind. In authorised testing you **clean up and document — you do not destroy the client's evidence.** Log-tampering / anti-forensics is done **only if explicitly in scope** (a red-team detection test), and then to *measure* whether the SOC caught it.

| Attacker clears | Defender's counter |
|---|---|
| Shell history (`history -c`) | history shipped to a remote logger; session recording |
| `/var/log` auth/system logs | centralised / append-only logging survives local wipes |
| File timestamps (timestomping) | inode change-time + remote file-integrity monitoring |

☐ Planted binaries/SUID/scripts/temp files removed ☐ Test accounts/keys/cron removed ☐ Modified files restored ☐ Every artifact logged with timestamps

### Phase 7 · Reporting
**Objective:** make every finding understandable and fixable — **chain + root cause + one concrete, testable fix per hop.**
☐ Chain documented hop-by-hop with evidence ☐ Severity + root cause per finding ☐ One concrete fix each ☐ Artifacts created/removed listed. See [SOP — report structure](#web-mode-sop-report).

### Signals → likely flaw → first probe
When you see the signal, reach for that probe first:

| You observe | Likely flaw | First probe |
|---|---|---|
| Input echoed into command-style output, or built into a filename | OS command injection ([WEB-INJ-05](#web-inj-05)) | `; id #` · `$(id)` |
| Input becomes a file path; "no such file" errors | Path traversal / LFI ([WEB-SRV-01](#web-srv-01)) | `../../../../etc/passwd` |
| Input reflected into the page unescaped | XSS ([WEB-CLI-01](#web-cli-01)) | `<b>probe</b>` → JS marker |
| SQL error, or boolean-different responses | SQL injection ([WEB-INJ-01](#web-inj-01)) | `'` · `' OR '1'='1` |
| Input rendered by a template engine | SSTI ([WEB-INJ-06](#web-inj-06)) | `{{7*7}}` · `${7*7}` |
| Opaque blob/cookie controls state | Insecure deserialization ([WEB-SRV-04](#web-srv-04)) | tamper + resend; look for pickle/Java/PHP markers |
| A value computed and signed in client code | Secret/signature in the client | recompute with the leaked key |

### Technique patterns
**A · Input lands in a shell (command injection).** Probe `; id`, `&& id`, `| id`, `$(id)`, `` `id` ``; comment an appended suffix with `#`; wrap on `; true #` if output is hidden. Escalate: `ls` → read app source → `find / -name '<pattern>' 2>/dev/null | head`.
**B · Predictable / derived credentials.** Signal: a keygen/rotation script, or a password built from hostname/MAC/timestamp + in-file salt. **Recompute, don't crack:** `pw = sha256(public_value + in_file_salt).hexdigest()[:N]`; verify it equals the script's own output.
**C · Password in hand, but su/sudo wants a TTY.** Spawn a PTY and drive it:
```python
python3 -c 'import pty,os,time
pid,fd=pty.fork()
if pid==0: os.execvp("su",["su","<USER>","-c","<CMD>"])
time.sleep(.4); os.write(fd,b"<PASSWORD>\n")
while True:
 try: d=os.read(fd,4096)
 except OSError: break
 if not d: break
 os.write(1,d)'
```
**D · Privileged job over a writable directory.** A root/service/cron process reads or executes files from a dir a lower user can write → drop a payload; let it run:
```bash
#!/bin/bash
cp "$PROOF_FILE" "$OUT"; chmod 644 "$OUT"            # read the prize, OR:
cp /bin/bash "$SUID_COPY"; chmod 4755 "$SUID_COPY"   # SUID-root shell → "$SUID_COPY" -p
```
Confirm with `id` (expect `uid=0`); remove `$SUID_COPY` at cleanup.
**E · Enumerate as each new identity.** Each user reads different files — a dir you couldn't traverse may now open. Run the Phase-4 list again on every hop.

### Quick run-sheet (field reference)
Tick top to bottom; repeat the priv-esc block per hop.
*Recon & baseline:* ☐ endpoints/params/methods + client JS secrets ☐ baseline a known-good input ☐ note how input appears (echo/filename/error/redirect).
*Find & confirm:* ☐ identify the sink (shell/path/SQL/template/deserializer) ☐ probe cheapest-first (`../` → `; | $()` `` ` `` → template/deser) ☐ confirm with a benign oracle ☐ handle quirks (exit-0, suffix, encoding).
*Post-exploitation footing:* ☐ stable shell / PTY ☐ `id`, `sudo -l`, `groups` ☐ dotfiles + history + notes ☐ app source & configs for secrets.
*Priv-esc (per boundary):* ☐ SUID ☐ timers/cron/services ☐ writable files a privileged process touches ☐ derivable/stored creds ☐ pick the door → exploit → re-enumerate.
*Close-out:* ☐ capture agreed proof ☐ remove planted artifacts ☐ record chain + root cause + one fix each.

### Worked example
Every phase above is run end-to-end on a real box in [WEB-THM-03 · Cypher Stream](#web-thm-03) (game score-forgery → web RCE → `relay` → `operator` → `root`).

### Glossary
**RCE** run your own commands on the target · **Sink** where your input is used (shell/path/SQL/template) · **Benign oracle** a harmless command (`id`) used only to prove the flaw · **PTY** a fake terminal `su`/`sudo` demand for a password · **SUID** a flag that runs a program as its owner (SUID-root shell = instant root) · **HMAC/salt** a keyed signature / fixed hash input — public key or salt protects nothing · **URL-encoding** `%XX` transport packaging; decode to see the real command.

### Sources
*The Hacking Phases — Field Book* (canonical method) · *Web-App → Root: Pentest Playbook* (quick field reference) — both distilled from the Cypher Stream engagement · aligned to your own notes' structure: WebAppSec_Interview_Answer_Sheet.md (WSTG 8-step vs CEH phases vs network pentest; the "no covering tracks in authorised tests" rule) and CyberSecurity_Interview_Cheat_Sheet.md (10-stage methodology; NIST SP 800-115 / PTES / OSSTMM / PCI / Stuttard & Pinto).
