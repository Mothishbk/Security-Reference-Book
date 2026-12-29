<!-- status: done -->
## WEB-EH-04 · Stage 4 — Enumeration {#web-eh-04}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** pull real detail out of each open service — users, shares, directories, versions, misconfigurations. Enumeration is where most footholds are actually found.

### Network services
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[enum4linux-ng](https://github.com/cddmp/enum4linux-ng)** | `FREE` `CLI` | SMB/Windows: users, shares, groups, policy | `enum4linux-ng -A target` |
| **smbclient / [smbmap](https://github.com/ShawnDEvans/smbmap)** | `FREE` `CLI` | list & browse SMB shares | `smbmap -H target`, `smbclient -L //target` |
| **rpcclient** | `FREE` `CLI` | query MSRPC (user/SID enumeration) | `rpcclient -U "" target` → `enumdomusers` |
| **ldapsearch** | `FREE` `CLI` | dump LDAP/AD directory objects | `ldapsearch -x -H ldap://target -b "dc=t,dc=com"` |
| **snmpwalk** | `FREE` `CLI` | SNMP: interfaces, processes, sometimes creds | `snmpwalk -v2c -c public target` |

### Web services
| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[Gobuster](https://github.com/OJ/gobuster) / [ffuf](https://github.com/ffuf/ffuf) / [feroxbuster](https://github.com/epi052/feroxbuster)** | `FREE` `CLI` | brute-force directories, files, vhosts, params | `ffuf -u https://target/FUZZ -w wordlist.txt` |
| **[Nikto](https://github.com/sullo/nikto)** | `FREE` `CLI` | quick web-server misconfig & known-file scan | `nikto -h https://target` |
| **[Nmap NSE](https://nmap.org/book/nse.html)** | `FREE` `CLI` | scripted service enumeration | `nmap --script "http-enum,smb-enum-shares" target` |

> **Web pentest:** this stage overlaps [Testing by Functionality](#web-part-25) — once you've mapped directories and endpoints, start the per-feature checks there.

**Next:** take the versions and misconfigs into [Stage 5 vulnerability analysis](#web-eh-05).
