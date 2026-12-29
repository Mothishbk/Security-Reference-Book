<!-- status: done -->
## WEB-THM-03 · Cypher Stream (TryHackMe) {#web-thm-03}

### At a glance
**Target:** a Linux web-app box (ransomware "Yeti" theme) · **Platform:** TryHackMe · **Theme:** full **web-app → root** chain.
**Chain:** client-side **score forgery** (unlock `/vault`) → **OS command injection** (RCE as `relay`) → **derived-credential** recompute + **PTY `su`** (→ `operator`) → **root-run job over a writable dir** (→ `root`).
**Flags:** 4 (Vault, Enum, Operator, Root). **The one question that drove every move:** *"who is trusted here, and do I control what they trust?"*
**Attack surface:** effectively one endpoint — `POST /api/recover` taking a `household` field.

### Methodology mapping
Run end-to-end against [WEB-MTH-02 · The Hacking Phases](#web-mth-02). *Phases 2–4 spiral — re-run at each privilege boundary.*

| Phase | On Cypher Stream |
|---|---|
| **1 · Recon** | One endpoint `POST /api/recover`; note every user-controlled input and what it feeds. |
| **2 · Enumeration** | Baseline `household=creekside_inn` → echoed into log lines and turned into `<name>.enc` (input → filename). |
| **3 · Vuln analysis** | Rank classes by cost; probe `../` then `; / $()` — one char tells them apart. |
| **4 · Exploitation** | `; id #` → `uid=relay`. Confirm with a benign oracle before loot. |
| **5a · Situational awareness** | Read source, `.bash_history`, README, `sudo -l`, SUID — the intended path is usually written down. |
| **5b · Privilege escalation** | Derived password + PTY `su` (relay→operator); root-run job (operator→root). Re-enumerate as each user. |
| **6 · Cleanup** | Remove `/tmp/rootbash` + temp files — delete planted SUID/backdoors. |
| **7 · Reporting** | Chain + root cause + one fix per hop (below). |

### Reasoning chain — what was checked first, and why
**Connectivity:** unwinnable game → client holds the key (forge the win) → reach `/vault` → the recover endpoint runs input in a shell → RCE as `relay` → the box documents its own path (history/keygen) → recompute operator's password → PTY `su` → root job over operator's dir → root.

1. **Stage 0 — the game is unwinnable by design** (10 ms window) *(why: stop playing, look at how the win is judged)*. The score is **computed and signed in the browser**, so the client holds the secret → **forge** a winning score+signature instead of playing. `sig = HMAC_SHA256(secret, str(score))`, secret `yeti-loves-round-numbers` → compute offline, POST to `/api/score`, unlock `/vault`. *A signature only protects you if the key stays secret.*
2. **Stage 1 — foothold** *(why: the portal returned raw `[recover]…` log lines and echoed input into a filename → raw program output + input-as-filename = the server runs a program with my string in it)*. **Baseline first**, then the cheapest breakout: `creekside_inn; id #` → `uid=1001(relay)`. `;` chains a command, `#` hides the appended `.enc`, `; true #` forces exit 0 so output isn't swallowed. *Confirm with `id`, not loot.*
3. **Stage 2 — relay → operator** *(why: enumerating as relay, `.bash_history` showed the author's own `su operator` path, and `keygen.py` built the password from public data → recompute, don't crack)*. `password = sha256(hostname + "ransommit-cypher-2026")[:16]` = `88986b5ea2e6d9c5`. SSH is key-only, so **change the delivery, not the goal**: `su` needs a terminal → give it a fake one with `pty.fork()` running `su operator -c`, auto-typing the password. *The box documents its own path — read it.*
4. **Stage 3 — operator → root** *(why: operator had no sudo → stop hunting sudo; enumerate for anything root does to files operator controls)*. The README + `relay-maintenance-runner.py` revealed a **root loop running `/bin/bash` on operator-owned files** in `~/maintenance/`. Drop a script there → root runs it: `cat /root/root.txt > /tmp/root_flag.txt; cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash`. *A root process acting on lower-privilege files = root. Clean up the SUID after.*

### Flags & exploits inventory
| Stage | Flag | Location | Technique |
|---|---|---|---|
| Vault | `THM{the_stream_gives_up_its_files}` | `/home/relay/user.txt` | OS command injection |
| Enum | `THM{the_key_was_hiding_in_the_comments}` | `/opt/cypher-stream/flag_enum.txt` | readable after RCE |
| Operator | `THM{same_recipe_every_time}` | `/home/operator/operator.txt` | derived password + `su` |
| Root | `THM{the_yeti_trusted_too_soon}` | `/root/root.txt` | maintenance-runner abuse |

**Exploits:** client-side HMAC score forgery · OS command injection (`; id #`, `; true #` exit-0 wrap, `#` suffix comment) · deterministic/derived credential (recompute, don't crack) · non-interactive **PTY `su`** delivery · privilege escalation via a **root-run job over a writable directory** (+ SUID-bash persistence, removed at cleanup).

### Root cause & fixes (report)
| Hop | Root cause | Fix |
|---|---|---|
| Portal | user input built into a shell string | `subprocess.run([...], shell=False)`; allowlist `household`; no traversal |
| keygen | secret derived from a public value + in-file salt | random secret in a protected store; rotate with real entropy |
| su/SSH | a reproducible password existed at all | don't derive credentials from discoverable inputs |
| Maintenance runner | root executes files from a user-writable dir | validate/sign payloads; run unprivileged; never `bash <file>` as root |

### Techniques → SRB mapping
[WEB-INJ-05 · Command Injection](#web-inj-05) (the foothold) · [WEB-MTH-02 · Hacking Phases](#web-mth-02) (the method) · [SOP / Engagement Mode](#web-mode-sop) (how to run it on a real test). Client-side-secret forgery is the same class as [WEB-IAM-04 · JWT](#web-iam-04) trust-the-client failures.

### Gotchas (in order)
1. Game unwinnable → **forge** the signed score (client holds the key). 2. Output swallowed on non-zero exit → wrap on `; true #`. 3. Appended `.enc` → comment with `#`. 4. SSH key-only → **PTY `su`**, don't fight the SSH config. 5. No `sudo` for operator → enumerate for a **root job over a writable dir**. 6. Remove the planted SUID bash at close-out.

### Sources
*Cypher Stream — THM Walkthrough & Methodology* (run-log) · generic method in [WEB-MTH-02](#web-mth-02).
