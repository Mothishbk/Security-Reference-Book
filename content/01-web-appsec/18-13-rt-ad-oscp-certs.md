<!-- status: done -->
## WEB-RT-03 · AD, OSCP & certification path {#web-rt-03}

> <span class="tag">`[RedTeam]`</span> · **Goal** the study map for the OSCP / red-team route — Active Directory, buffer overflow, repos, and where certs lead. *Source: course notes [[R1]](#web-ref-01); all links in [References](#web-ref-01).*

### TryHackMe rooms to practise
- **Active Directory:** [Windows AD Basics](https://tryhackme.com/room/winadbasics) · [Attacktive Directory](https://tryhackme.com/room/attacktivedirectory) · [Attacking Kerberos](https://tryhackme.com/room/attackingkerberos) · Breaching Active Directory (`breachingad`)
- **Buffer overflow:** Buffer Overflow Prep (`bufferoverflowprep`)
- **Host exploitation series:** Blue → Ice → Blaster (see [Blue walkthrough](#web-rt-02))

### GitHub repos for OSCP / AD
| Repo | Use |
|---|---|
| **[sensepost/ruler](https://github.com/sensepost/ruler)** | abuse Exchange/Outlook rules |
| **[Orange-Cyberdefense/ocd-mindmaps](https://github.com/Orange-Cyberdefense/ocd-mindmaps)** | pentest mind-maps (great methodology reference) |
| **[0xsyr0/OSCP](https://github.com/0xsyr0/OSCP)** | OSCP cheat-sheet collection |
| **[muckitymuck/OSCP-Study-Guide](https://github.com/muckitymuck/OSCP-Study-Guide)** | OSCP study guide |
| **[attackdebris/kerberos_enum_userlists](https://github.com/attackdebris/kerberos_enum_userlists)** | Kerberos user-enum wordlists |

### Reference guides & profiles
- **s0cm0nkey's Security Reference Guide** — [s0cm0nkey.gitbook.io](https://s0cm0nkey.gitbook.io) — huge linked index: Cyber Intelligence; Red/Offensive Ops (Recon & Scanning, Exploitation, Post-Exploitation, Attacking Active Directory, Lateral Movement, Password Attacks, Web App Hacking, Red/Purple Teaming, Physical, Wireless, Social Engineering).
- GitHub profiles to follow: **[Cryillic](https://github.com/Cryillic)**, **[s0cm0nkey](https://github.com/s0cm0nkey)**.
- **[RWX.GG OSCP notes](https://gitlab.com/rwx.gg/oscp)** (rwxrob) — OSCP study notes/knowledge base.
- **[Ultimate Cybersecurity Master Guide](https://codeberg.org/PNWComputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)** — broad knowledge base; use its red-team / offensive sections (blue-team/IT parts are out of scope here).

### Certification roadmap *(from the course image)*
- **Web track:** eJPT → eWPT → eWPTXv2 → **AWAE / OSWE**
- **Network/red-team track:** eJPT → **OSCP** / **PNPT** → **CRTP** → **CRTO** → **eCPTX**

### Hardening note (personal)
The course also suggested a secure DNS resolver — **Comodo Secure DNS** (Primary `8.26.56.26`, Secondary `8.20.247.20`). Not methodology; included for completeness.

**See:** full source list in [References & Sources](#web-ref-01).
