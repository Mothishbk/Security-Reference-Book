<!-- status: done -->
## WEB-EH-09 · Stage 9 — Lateral Movement / Pivoting {#web-eh-09}

> ⚠ **LAB / authorised red-team only.** <span class="tag">`[ToolArsenal]`</span> · **Goal** use the first foothold to reach other hosts — pivot through the network, reuse credentials, and work toward the agreed objective (often Domain Admin or a specific "crown-jewel" system).

| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[BloodHound / SharpHound](https://github.com/SpecterOps/BloodHound)** | `FREE` | map AD trust & permission paths | collect, then query "shortest path" to the objective |
| **CrackMapExec / [NetExec](https://github.com/Pennyw0rth/NetExec)** | `FREE` `CLI` ⚠ | spray creds/hashes across many hosts, check access | `netexec smb 10.10.10.0/24 -u user -H hash` |
| **[Impacket](https://github.com/fortra/impacket)** (psexec/wmiexec/secretsdump) | `FREE` `CLI` ⚠ | remote exec & credential dumping | `wmiexec.py domain/user@target` |
| **[Evil-WinRM](https://github.com/Hackplayers/evil-winrm)** | `FREE` `CLI` ⚠ | interactive WinRM shell | `evil-winrm -i target -u user -H hash` |
| **[Responder](https://github.com/lgandx/Responder)** | `FREE` `CLI` ⚠ | poison LLMNR/NBT-NS to capture hashes | run on the segment → capture NetNTLM → crack/relay |
| **[proxychains](https://github.com/rofl0r/proxychains-ng) / [chisel](https://github.com/jpillora/chisel) / [sshuttle](https://github.com/sshuttle/sshuttle)** | `FREE` `CLI` ⚠ | tunnel your tools through the foothold | build a SOCKS proxy, run Nmap/CME through it |

**Core techniques:** pass-the-hash, pass-the-ticket, credential reuse, Kerberoasting. BloodHound tells you *which* path is shortest; the exec tools walk it.

> **Scope is a hard wall.** Pivot only to hosts/segments the Rules of Engagement list. One step outside = stop and check with the client. **Prove reachability, don't ransack.**

**Next:** once the objective is proven, move to [Stage 10 — tracks & reporting](#web-eh-10).
