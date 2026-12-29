# 00 · Start Here {#web-start}

**Security Reference Book — Stream 01: Web & Red-Team Pentest**
Owner: Mothish B.K · Notes · SOP · Reference book · Edition 1 (built 2026-11-24)

This book merges all of your web-security and red-team material into one place. Every repeated fact appears once, and every chapter lists the source files it came from. It works in **four modes — each has its own section** in the nav:

| Mode | Use it when… | What you get |
|---|---|---|
| [**① Learn Mode**](#web-mode-learn) | meeting a topic for the first time | plain-English explanation, analogy, key facts |
| [**② Practice / Lab Mode**](#web-mode-practice) | exploiting it hands-on in a lab | ordered steps, payload tables, tools, ☐ checklists |
| [**③ SOP / Engagement Mode**](#web-mode-sop) | running a real authorised test | methodology, master checklist, remediation to report |
| [**④ Interview / Revision Mode**](#web-mode-interview) | prepping for interviews / certs | model answers, one-liners, spaced-repetition plan |

## 📖 Read me first — how to use this book {#web-readme}

> **ADHD-friendly quick guide. One job per door — pick your door, go.**

### Pick your door (start here)

| You need… | Go to | Do this |
|---|---|---|
| 🔧 **A payload / exploit NOW for a lab** | **[Hunting Library](#web-hunt)** | Press `/`, type the bug, open the `WEB-HUNT` page, click the payload file to expand. |
| 📘 **To learn a topic** | **[Core reference — Parts 1–7](#web-part-1)** | Open the `WEB-xxx` page, read top → bottom. |
| 🎯 **To run a real authorised test** | **[WSTG method](#web-mth-01)** + **[Engagement toolkit](#web-mth-03)** | Follow the 8 steps; copy the finding/report templates. |
| 💬 **Interview / revision** | **[Part 9](#web-part-9)** + each page's Revision box | Read the Q&A and one-liners. |

**The one that trips people up:** when you need the exploit for lab work, go to the **Hunting Library (`WEB-HUNT` pages)** — *not* the learn/practice pages. The taught page *explains* the bug; the Hunting page *hands you the payload*.

### Two kinds of page — how to tell them apart

| | Taught topic | Hunting Library |
|---|---|---|
| **ID** | `WEB-INJ-01`, `WEB-CLI-01`… | `WEB-HUNT-01`… |
| **For** | understanding + practising | grabbing payloads |
| **Spot it by** | a *Level · Prereqs · Lab · Goal* header, 14 sections | a purple **source banner** + collapsible **payload files** |
| **Jump across** | 🔧 **Payload bank** link at the top | **SRB topic** link at the top |

### Get to a payload in 3 steps
1. Press **`/`**
2. Type the bug (e.g. `sqli`, `ssrf`, `xxe`)
3. Open the `WEB-HUNT` result, click a payload file to expand (search auto-opens the matching one)

### Navigate — what is what
1. **`/`** — search everything; ↑/↓ then Enter to open
2. **Left spine** — six shelves: *Getting started · Study modes · Core reference · Labs · Hunting library · Appendix*
3. **Right rail** — jump inside the current page
4. **Top-right** — dark / light
5. **☰** (phone) — opens the left spine

### Symbols you'll see
- **🔧 Payload bank** — link from a taught page to its payloads
- **⚠ Lab / authorised use only** — destructive; use a non-destructive proof, never prod
- **Level · Prereqs · Goal** — top line of every taught topic
- **`[HackTricks]` `[PayloadsAllTheThings]` `[OWASP-Hunting]` `[SRB]`** — where that line came from

### The 4 study modes (one line each)
- **[Learn](#web-mode-learn)** — first time on a topic
- **[Practice / Lab](#web-mode-practice)** — exploiting hands-on
- **[SOP / Engagement](#web-mode-sop)** — a real authorised test
- **[Interview / Revision](#web-mode-interview)** — prep

**Next: press `/` and type the bug you're working on.**

## Use this as your one source (your HackTricks)

This book is built to be **the single place you go** for web app security — like HackTricks, but made from your own material and trusted. Use it two ways:

- **To learn** — read a topic top to bottom: what it is, how it works, the impact, then the revision box. Start in [Learn Mode](#web-mode-learn).
- **To do a task** — in the middle of a lab or a real test, press **`/`** to search, jump straight to the topic, and work from its **Exploitation SOP**, **payload tables** and **Tools/commands** sections. The methodology to run a whole engagement is in [WEB-MTH-01 (OWASP WSTG)](#web-mth-01); taking a box to root is in [WEB-MTH-02](#web-mth-02).

Everything is cross-linked and searchable, so one lookup gives you both the explanation and the commands. Keep this open while you study and while you work.

## How the book is organised

- **Streams** are subject areas. Each stream is one OneNote **section** and one Word file. Stream 01 covers web application security and red-team pentest. Later streams, such as Network Pentest, use the same template and the same rules.
- **Parts** group topics by family (Injection, Server-side, Client-side…). In OneNote each Part is a page and its topics are **subpages**.
- **Topic pages** all follow the same fixed template, so you always know where to look. See [Template & how to add a topic](#web-template).

## How to approach this book

The book works in **four modes — each is now its own section** in the nav. Pick the one that matches what you're doing; each mode just reads different sections of a topic page.

| Mode (its own section) | Use it when… | It reads |
|---|---|---|
| [① Learn Mode](#web-mode-learn) | meeting a topic for the first time | At a glance · How it works · Impact · Revision box |
| [② Practice / Lab Mode](#web-mode-practice) | exploiting it hands-on in a lab | How to find it · Exploitation SOP · ☐ checklists |
| [③ SOP / Engagement Mode](#web-mode-sop) | running a real authorised test | Methodology · Part 8 SOP · Exploitation SOP · Prevention |
| [④ Interview / Revision Mode](#web-mode-interview) | prepping for interviews / certs | Revision box · Interview Q&A · Parts 9–10 |

**New here?** Start in [Learn Mode](#web-mode-learn) — it has the suggested first path through the book.

## Legend

| Mark | Meaning |
|---|---|
| **☐** | Checklist item: tick it in a lab or test |
| **⚠ Conflict** | Two sources disagree or one source is wrong. The difference is explained and logged in [Conflicts & corrections log](#web-app-02) |
| **GAP** | The template asks for this, but none of your sources cover it. Nothing is invented to fill it |
| **Sources** | The files a page was built from, listed at the bottom of every topic page |

> **Rule of the book:** your material comes first — course slides, your notes, your lab write-ups. A trusted outside source (OWASP/WSTG, PortSwigger, HackTricks, PayloadsAllTheThings, official docs) is added **only when it makes a topic, command or script genuinely more useful**, and it is always tagged so you can see where it came from. Nothing is invented; a real gap with no good source is marked, never guessed. Corrections are made only where a source is broken or two sources disagree, and every one is logged.

> **Payloads are kept verbatim.** Every payload, command, exploit string and script is preserved exactly as given — it is used as-is for lab work. New payloads may be added (always tagged with their source) and a broken-looking one may get a note, but an existing payload is never edited, reformatted or "corrected".

> **Only test systems you are authorised to test.** Every payload and step in this book is for labs and authorised engagements.

## Streams in this book

| # | Stream | Status | Section / file |
|---|---|---|---|
| 01 | Web Application Security | Active, this section | `SRB 01 · Web Application Security` |
| 02 | Network Pentest / VAPT | Planned: material is parked in [Parking lot](#web-app-04) | — |
| 03 | AppSec Tooling & DevSecOps | Planned: material is parked in [Parking lot](#web-app-04) | — |
