<!-- status: done -->
## Navigate by purpose — what to read for what {#web-navigate}

> Don't read this book front to back. **Pick your goal below and follow that route.** Each route lists the chapters in order and what each is for.

### 3 ways to move around
- **Search box** (top) — full-text across every page. Also supports `tag:` search (e.g. `tag:BugBounty`, `tag:RedTeam`) — see the [tag legend](#web-tags).
- **Sidebar / [Book index](#web-start)** — every page, grouped.
- **Cross-links** — every page links to the deeper or related topic; follow them.

---

### 🕸 "I want to hack a web app" (web pentest)
1. [Foundations](#web-part-1) — how the web works, HTTP, the security model
2. [Methodology, Recon & Bug Bounty](#web-part-2) → [WSTG method](#web-mth-01) and the [full WSTG v4.2 checklist](#web-wstg-01) — *how to test, step by step*
3. [Testing by Functionality](#web-part-25) — per-feature playbooks (login, upload, cart…)
4. The vulnerability families — [Injection](#web-part-3) · [Server-side](#web-part-4) · [Client-side & Browser](#web-part-5) · [Identity, Access & APIs](#web-part-6) · [Logic & Emerging](#web-part-7)
5. [Hunting Library](#web-hunt) — ready payloads · [Payload bank](#web-part-98)
6. [SOP master checklist](#web-part-8) — run nothing-missed on a real target

### 🔌 "I want API security"
1. [**API Security**](#web-part-65) — the dedicated track, built on the [OWASP API Security Top 10](#web-api-01)
2. [API recon & testing methodology](#web-api-02) → [BOLA & BFLA](#web-api-03) → [data, resources & inventory](#web-api-04)
3. Shared bugs it links to: [Authentication](#web-iam-01) · [JWT](#web-iam-04) · [GraphQL](#web-iam-05) · [access control / IDOR](#web-iam-03)
4. [WSTG → API Testing (APIT)](#web-wstg-01) checklist · [Hunting Library](#web-hunt) for payloads

### 🔴 "I want red team / network pentest"
1. [The 10 Stages of Ethical Hacking](#web-part-18) — recon → scanning → enum → exploit → privesc → lateral → report (the backbone)
2. Red-team depth: [Scanning & nmap cookbook](#web-rt-01) · [Blue / EternalBlue walkthrough](#web-rt-02) · [AD, OSCP & certs](#web-rt-03)
3. [Basics & Toolkit](#web-part-15) — command line, Netcat, passive recon
4. [TryHackMe machines](#web-thm) to practise

### 💰 "I want to do bug bounty"
1. [Recon & subdomain enumeration](#web-bb-01) → [Per-target workflow](#web-bb-02)
2. [Programs & responsible disclosure](#web-bb-03) — where to hunt, how to report
3. [The IDOR 30-minute playbook](#web-bb-04) — the highest-ROI starter bug
4. [Practice, tools & learning](#web-bb-05), then the web-pentest route above for the actual bugs

### 🧠 "I'm starting from scratch"
1. [Start Here](#web-start) → [Learn Mode](#web-mode-learn)
2. [Foundations](#web-part-1) → [Basics & Toolkit](#web-part-15)
3. One family at a time ([Injection](#web-part-3) first), with the **sticky-board** companion for memory
4. Keep the [tag legend](#web-tags) handy so the colours make sense

### 🎤 "I'm prepping for an interview"
1. [Interview bank](#web-part-9) + [Interview / Revision mode](#web-mode-interview)
2. The spoken **interview-answer** companion (35 bugs, said like a pro)
3. [Rapid revision](#web-part-10) the night before

### 📜 "I'm studying for OSCP / a cert"
1. [The 10 Stages](#web-part-18) + [AD, OSCP & cert path](#web-rt-03)
2. [SOP master checklist](#web-part-8) to build engagement discipline
3. [TryHackMe machines](#web-thm) + the OSCP resources in [References](#web-ref-01)

### ⚡ "I'm mid-lab and need a quick lookup"
- `tag:` or full-text **search** → [Hunting Library](#web-hunt) → [Payload bank](#web-part-98) → [Testing by Technology](#web-part-27) (Jenkins, WordPress…)

---

> **Not sure which family a bug is in?** The colours tell you: 🟥 Injection · 🟦 Server-side · 🟩 Client-side · 🟨 Identity/Access/API · 🟪 Logic. Full key on the [tag legend](#web-tags).
