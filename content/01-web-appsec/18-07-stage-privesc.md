<!-- status: done -->
## WEB-EH-07 · Stage 7 — Privilege Escalation {#web-eh-07}

> ⚠ **LAB / authorised only.** <span class="tag">`[ToolArsenal]`</span> · **Goal** go from the low-privilege foothold to **root / Administrator / Domain Admin** by finding a misconfiguration or local weakness.

| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[LinPEAS / WinPEAS](https://github.com/peass-ng/PEASS-ng)** | `FREE` `CLI` | automated local privesc enumeration (Linux/Windows) | run on target → read the red/yellow highlighted findings |
| **[LinEnum](https://github.com/rebootuser/LinEnum) / [linuxprivchecker](https://github.com/sleventyeleven/linuxprivchecker)** | `FREE` `CLI` | Linux privesc checklist script | run, review SUID/cron/sudo findings |
| **[GTFOBins](https://gtfobins.github.io) / [LOLBAS](https://lolbas-project.github.io)** | `FREE` | how a *legit* binary can be abused to escalate | look up the SUID/sudo binary you found → copy the escalation one-liner |
| **[pspy](https://github.com/DominicBreuker/pspy)** | `FREE` `CLI` | watch processes/cron without root | run → spot a root cron running a writable script |
| **[Windows Exploit Suggester](https://github.com/bitsadmin/wesng) / [PrivescCheck](https://github.com/itm4n/PrivescCheck)** | `FREE` `CLI` | map patch level & misconfigs to privesc | run against systeminfo → candidate exploits |
| **[PowerUp (PowerSploit)](https://github.com/PowerShellMafia/PowerSploit)** | `FREE` ⚠ | Windows service/registry privesc checks | `Invoke-AllChecks` |
| **[Mimikatz](https://github.com/gentilkiwi/mimikatz)** | `FREE` ⚠ | dump Windows creds/hashes/tickets from memory | `sekurlsa::logonpasswords` (needs local admin) |
| **[BloodHound / SharpHound](https://github.com/SpecterOps/BloodHound)** | `FREE` | map Active Directory attack paths to DA | collect with SharpHound → query "shortest path to Domain Admins" |

> **Method beats tools:** check **sudo rights, SUID/SGID binaries, cron jobs, writable paths/services, kernel version, stored creds**. The scripts above just surface these faster. Confirm the path by hand before using it.

**Next:** with elevated access, only continue to [Stage 8](#web-eh-08)/[Stage 9](#web-eh-09) if the engagement scope calls for it.
