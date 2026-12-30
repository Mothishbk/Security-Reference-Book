<!-- status: done -->
# Part · References & Sources {#web-part-99}

## WEB-REF-01 · External sources & reference list {#web-ref-01}

> Every outside source used in this book — course material, GitHub repos, sites, PDFs, TryHackMe rooms, tools and people. Your own notes and payloads are not listed here; this is the **external** material, kept separate so it's clear what came from where. *Images from the source docs were transcribed into the relevant pages (not embedded) and are cited to the resource they came from.*

### Primary source documents (yours / course)
- **[R1] "Passive-Information gathering tools"** — Red-Team hacking course notes (docx, 24 Dec 2026). Basis of the Bug-Bounty pages (merged into [Methodology & Recon](#web-part-2)) and the red-team pages (merged into the [10-Stage arsenal](#web-part-18)). Contained 13 images (OWASP WSTG checklist, scanning-tool list, port-discovery mindmap, nmap command screenshots, firewall-evasion, Comodo DNS, per-subdomain workflow, s0cm0nkey guide, cert roadmap) — all transcribed into those pages.
- **"commandlinefun"** — TryHackMe notes (docx) → basis of [Basics: command line](#web-bas-01) & [Netcat](#web-bas-02); plus the *googledorking* room → [Passive recon](#web-bas-03).
- **Advanced Web Application Penetration Testing Checklist** — Notion (`nebulous-gem-db8.notion.site`) → the <span class="tag">`[AdvWebPentestChecklist]`</span> pages ([Functionality](#web-part-25), [Technology](#web-part-27), [Payload bank](#web-part-98)).

### TryHackMe rooms
- **Blue** `tryhackme.com/room/blue` — EternalBlue host exploitation ([walkthrough](#web-rt-02)). Series: **Ice** `/room/ice`, **Blaster** `/room/blaster`.
- **[Windows AD Basics](https://tryhackme.com/room/winadbasics)** · **[Attacktive Directory](https://tryhackme.com/room/attacktivedirectory)** · **[Attacking Kerberos](https://tryhackme.com/room/attackingkerberos)** · **Breaching AD** `tryhackme.com/room/breachingad` · **Buffer Overflow Prep** `tryhackme.com/room/bufferoverflowprep`.

### GitHub repositories
- **[obheda12/GitDorker](https://github.com/obheda12/GitDorker)** — GitHub dork automation *(course flagged as possibly dated)*.
- **[Viralmaniar/BigBountyRecon](https://github.com/Viralmaniar/BigBountyRecon)** — 58+ dorks/lookups per target.
- **[m0chan/BugBounty](https://github.com/m0chan/BugBounty)** — bug-bounty methodology & notes.
- **[reddelexc/hackerone-reports](https://github.com/reddelexc/hackerone-reports)** — curated HackerOne disclosure reports (the source for "read 3–5 reports a day").
- **[aboul3la/Sublist3r](https://github.com/aboul3la/Sublist3r)** · **[owasp-amass/amass](https://github.com/owasp-amass/amass)** · **[guelfoweb/knockpy](https://github.com/guelfoweb/knockpy)** — subdomain enumeration.
- **[beurtschipper/Depix](https://github.com/beurtschipper/Depix)** (original) · **[ilila/DepixForTest](https://github.com/ilila/DepixForTest)** — recover text from pixelated screenshots.
- **[sensepost/ruler](https://github.com/sensepost/ruler)** · **[Orange-Cyberdefense/ocd-mindmaps](https://github.com/Orange-Cyberdefense/ocd-mindmaps)** · **[0xsyr0/OSCP](https://github.com/0xsyr0/OSCP)** — OSCP/AD.
- **[muckitymuck/OSCP-Study-Guide](https://github.com/muckitymuck/OSCP-Study-Guide)** · **[attackdebris/kerberos_enum_userlists](https://github.com/attackdebris/kerberos_enum_userlists)** — OSCP / AD study.

### Reference sites & platforms
- **[HackTricks](https://book.hacktricks.xyz)** (doc wrote `hacktricks.io`) — how-to-test reference.
- **[s0cm0nkey's Security Reference Guide](https://s0cm0nkey.gitbook.io)** — linked offensive-security index.
- **[crt.sh](https://crt.sh)** · **[VirusTotal](https://www.virustotal.com/gui/home/search)** · **[OWASP favicon database](https://archive.owasp.org/index.php/OWASP_favicon_database)** · **[pagespeed.web.dev](https://pagespeed.web.dev/)** — recon helpers.
- **[Exploit-DB](https://www.exploit-db.com)** ([Google Hacking DB](https://www.exploit-db.com/google-hacking-database) · [Shellcodes](https://www.exploit-db.com/shellcodes)) · **[Vulners](https://vulners.com)** — exploit/CVE/dork/shellcode lookup.
- **[OWASP WSTG v4.2](https://owasp.org/www-project-web-security-testing-guide/)** — the testing standard; full checklist in-book at [WSTG v4.2 checklist](#web-wstg-01).
- **[Cloud-bucket hacking guide](https://medium.com/@anas-nady/everything-about-cloud-bucket-hacking-s3-gcs-azure-firebase-c027e9441ff9)** (S3/GCS/Azure/Firebase).
- **[OpenBugBounty](https://www.openbugbounty.org)** · **[Zerocopter](https://www.zerocopter.com)** — disclosure/bug-bounty platforms.
- **OWASP bWAPP** (itsecgames.com) — deliberately vulnerable practice app.
- **inteltechniques.com/tools** (Bazzell) · **[osintframework.com](https://osintframework.com)** — OSINT launchpads (also in [Stage 1](#web-eh-01)).

### Tools (sites)
- **[Nmap](https://nmap.org)** · **[Scapy](https://scapy.net)** · **[Nuclei](https://github.com/projectdiscovery/nuclei)** · **[Commix](https://github.com/commixproject/commix)** · **[wafw00f](https://github.com/EnableSecurity/wafw00f)** · **[ffuf](https://github.com/ffuf/ffuf)** / **[gobuster](https://github.com/OJ/gobuster)** / **[dirb](https://github.com/v0re/dirb)** · **[Wappalyzer](https://www.wappalyzer.com)** / **[WhatWeb](https://github.com/urbanadventurer/WhatWeb)** · **User-Agent Switcher** (browser extension).

### People & channels
- **Jason Haddix** — "Bug Bounty OSINT" methodology.
- **[NahamSec](https://www.youtube.com/@NahamSec)** · **[The XSS Rat](https://www.youtube.com/@theXSSrat)** (IDOR playbook) · **[cyberbugscybersecure](https://www.youtube.com/@cyberbugscybersecure)**.
- GitHub profiles: **[Cryillic](https://github.com/Cryillic)**, **[s0cm0nkey](https://github.com/s0cm0nkey)**, **[reddelexc](https://github.com/reddelexc)** (see hackerone-reports above).

### Broader external guides & knowledge bases
Large third-party study resources — use for going broader/deeper; not merged into this book (they're wide-ranging and separately maintained).
- **Ultimate Cybersecurity Master Guide** — Pacific NW Computers — [codeberg.org/PNWComputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE](https://codeberg.org/PNWComputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE). A red/blue/purple-team practitioner knowledge base (1,300+ wiki pages). For this book's scope use its **red-team / offensive and web** sections; its blue-team, IT and crypto-theory material is out of scope here.
- **RWX.GG — OSCP notes** (rwxrob) — [gitlab.com/rwx.gg/oscp](https://gitlab.com/rwx.gg/oscp). OSCP study notes / knowledge base from the rwxrob.live stream — complements the [OSCP path](#web-rt-03).

### Secure-DNS note (personal, non-methodology)
- **Comodo Secure DNS** — Primary `8.26.56.26`, Secondary `8.20.247.20`.

> **Note on completeness:** all GitHub handles and TryHackMe room slugs confirmed by you (2026-12-29). OSINT tool links also resolve in [Stage 1](#web-eh-01).
