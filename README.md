# Security Reference Book · Web & Red-Team Pentest

A single, consolidated, cross-linked reference for **web application security and red-team pentesting** — built from study notes, course material and hands-on labs. It merges everything into one place: learn notes, lab SOPs, interview prep, a tool arsenal, and a bug-bounty methodology.

> **Educational / authorised-lab use only.** Every offensive page is flagged for lab use. The guiding ethic throughout: **benign proof — prove the issue and stop.** Never test systems you don't own or aren't explicitly authorised to test.

## 📖 How to read it

Open **[`web/SRB_WebView.html`](web/SRB_WebView.html)** in any browser — it's a single self-contained file with the whole book: sidebar navigation, full-text search, tag search, light/dark mode, and cross-links. No build or server needed.

The raw source for every page lives in **`content/01-web-appsec/`** as Markdown. New to it? Open the in-book **"Navigate by purpose"** guide to pick a route (web hacking, API security, red team, bug bounty, interview, OSCP).

## 🗂 Repository layout (by file type)

| Folder | Contents |
|---|---|
| `content/01-web-appsec/` | the book — **214 Markdown pages**, one per topic |
| `web/` | `SRB_WebView.html` — the rendered, browsable single-file site |
| `build/` | the generator: `gen_webview.py`, `embed_webview.py`, `srb_site.html` (template) |
| `companion/` | study aids — the sticky-board revision system and the spoken interview-answer sheet |

## 🏷 Tag & colour system

Pages are tagged by track, and tags are colour-coded (search any with `tag:<name>`):

| Tag | Colour | Track |
|---|---|---|
| `[BugBounty]` | green | web bug-bounty methodology |
| `[RedTeam]` | crimson | network / AD / OSCP (red-team) |
| `[API]` | teal | API security (OWASP API Top 10) |
| `[ToolArsenal]` | indigo | the 10-stage tool arsenal |
| `[AdvWebPentestChecklist]` | indigo | imported advanced web pentest checklist |

Vulnerability families carry a colour spine: 🟥 Injection · 🟦 Server-side · 🟩 Client-side · 🟨 Identity/Access/API · 🟪 Logic. Full details on the in-book **Tag legend** page.

## 🧱 Structure of the book

- **Foundations** · **Basics & Toolkit** (command line, Netcat, passive recon)
- **The 10 Stages of Ethical Hacking** (tool arsenal, incl. network/AD/OSCP depth)
- **Methodology, Recon & Bug Bounty** (OWASP WSTG method + full WSTG v4.2 checklist, host-to-root, bug-bounty workflow, IDOR playbook)
- **API Security** (OWASP API Security Top 10 2023, API recon, BOLA/BFLA, data/resources/inventory)
- **Testing by Functionality** / **by Technology** · vulnerability-family deep dives (Injection, Server-side, Client-side, Identity/Access/API, Logic)
- **Hunting Library** · payload bank · interview bank · references

## 🔧 Rebuilding the web view

```bash
cd build
python3 gen_webview.py      # content/*.md  →  srb_data.json
python3 embed_webview.py    # srb_data.json + srb_site.html  →  SRB_WebView.html
```
(Requires `pandoc` for Markdown→HTML conversion.)

## 📚 Sources & credit

External sources (GitHub repos, tools, TryHackMe rooms, sites, people) are credited on the in-book **References** page. Content is a personal study consolidation; original tools and write-ups belong to their respective authors.

---

*Maintained by Mothish B.K · Edition: Web & Red-Team Pentest.*
