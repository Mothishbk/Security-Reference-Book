<!-- status: done -->
## Tag legend & colour system {#web-tags}

The book uses two colour systems. **Tags** (rounded uppercase pills) mark *where a page's content came from / which track it belongs to*. **Family colours** (the coloured spine on a page and the dot in the nav) mark *which vulnerability family* a page is.

### Tags — search any of them with `tag:<name>`
| Tag | Colour | Means | Where it's used |
|---|---|---|---|
| <span class="tag">`[BugBounty]`</span> | green | web **bug-bounty** methodology | the BB pages inside [Methodology, Recon & Bug Bounty](#web-part-2) — recon, per-target workflow, disclosure, IDOR playbook, practice |
| <span class="tag">`[RedTeam]`</span> | crimson | **network / AD / OSCP** (red-team) depth, not web-app | the RT pages inside the [10-Stage arsenal](#web-part-18) — scanning cookbook, Blue walkthrough, AD/OSCP/certs |
| <span class="tag">`[API]`</span> | teal | **API security** (OWASP API Security Top 10) | the [API Security](#web-part-65) part — Top 10, recon, BOLA/BFLA, data/resources |
| <span class="tag">`[ToolArsenal]`</span> | indigo | the **10-stage** tool arsenal (web + network + red-team) | [Part · 10 Stages](#web-part-18) — Stage 1–10 pages |
| <span class="tag">`[AdvWebPentestChecklist]`</span> | indigo | imported from the **Advanced Web App Pentest Checklist** (Notion) | [Testing by Functionality](#web-part-25), [Technology](#web-part-27), [Payload bank](#web-part-98) |

> **Quick rule:** green = web bug-bounty · crimson = red-team/network · teal = API security · indigo = arsenal/imported reference. Full source list for all of them is in [References](#web-ref-01).

### Family colours — the page spine & nav dot
Match the sticky-board scheme ([SRB sticky board](#web-hunt-01) uses the same five):

| Colour | Family |
|---|---|
| 🟥 red | Injection ([Part 3](#web-part-3)) |
| 🟦 blue | Server-side ([Part 4](#web-part-4)) |
| 🟩 green | Client-side ([Part 5](#web-part-5)) |
| 🟨 amber | Identity, Access & API |
| 🟪 purple | Logic & Emerging |
| indigo | everything else (foundations, methodology, basics, arsenal, references) |

> **Note:** tag pills and family spines can share a hue (e.g. green appears as both the `[BugBounty]` tag and the Client-side family spine) — they're different shapes in different places (a pill in the text vs a bar on the page edge), so they don't clash in practice.

### Other callout colours
Inside pages: a **red** box = ⚠ lab / payload / destructive; **grey** strip = page metadata (Level/Goal); **blue** = a note/tip; **orange** = caution/conflict. Code blocks carry a *"payload / command"* header bar.
