<!-- status: done -->
## WEB-BAS-03 · Passive information gathering (search-engine recon & Google dorking) {#web-bas-03}


> **Level** Beginner · **Prereqs** none · **Goal** find exposed pages, files and intel about a target **through search engines — without touching the target**. *Source: TryHackMe — googledorking.*

### At a glance
**Definition:** passive recon means you ask *third parties* (Google, caches, cert logs) instead of the target, so the target's logs never see you. Google dorking = using search operators to surface things a casual search wouldn't.
**Think of it like:** reading everything already written about a building from the public library, before you ever walk up to it.
**Maps to:** crawlers index the web → you query that index with precision operators → you find exposed files, panels and info leaks. (For the *tools* that do this at scale, see [Stage 1 of the arsenal](#web-eh-01).)

### How search engines see a site (crawlers & indexing)
- Search engines run **crawlers** (a.k.a. **spiders**) that discover content two ways: visiting a URL directly, and **following every link** they find — so one indexed page can drag its linked pages into the index too.
- The crawler stores keywords per domain in the engine's index; ranking/SEO then decides what shows first.
- **Takeaway for a tester:** anything linked and not deliberately blocked tends to get indexed — including files nobody meant to publish.

### robots.txt & sitemap.xml — read them first
- **`robots.txt`** (at `target.com/robots.txt`) tells crawlers which paths *not* to index. To a tester it's a **map of paths the owner wanted hidden** — admin panels, `/backup/`, staging — so it's often the most interesting file on the site. (It blocks polite crawlers, not you.)
- **`sitemap.xml`** is an XML list of pages the owner *wants* crawled — a ready-made inventory of the site's structure. Much faster than guessing filenames from a wordlist.

### Google advanced operators
Combine these to cut through the noise:

| Operator | Does | Example |
|---|---|---|
| `site:` | restrict to one domain | `site:bbc.co.uk` |
| `filetype:` | find a file extension | `site:bbc.co.uk filetype:pdf` |
| `intitle:` | phrase must be in the page title | `intitle:"index of"` |
| `inurl:` | phrase must be in the URL | `inurl:admin` |
| `cache:` | Google's cached copy of a URL | `cache:target.com` |
| `"..."` | exact phrase | `"internal use only"` |
| `-` | exclude a term | `site:target.com -www` |

**Worked example:** `site:bbc.co.uk filetype:pdf` returns every indexed PDF on that domain — documents you'd never find by guessing names.

### What passive recon turns up
Exposed documents (PDF, XLS, backups), directory listings (`intitle:"index of"`), login/admin panels, config and `.env` files, and error messages that leak stack/versions → feeds [info disclosure](#web-srv-08).

> **Legality.** Searching indexed, public data is legal — it's why dorking is so useful. What you *do* with a result (accessing something you shouldn't) is where legality turns. Collect here; act only within an authorised scope.

### Where this leads
This is the *concept* layer. For the full passive-recon **tool arsenal** with links — Shodan, Censys, theHarvester, Maltego, Dehashed, HIBP, SOCRadar, plus the launchpads [osintframework.com](https://osintframework.com), [inteltechniques.com/tools](https://inteltechniques.com/tools/) and [BigBountyRecon](https://github.com/Viralmaniar/BigBountyRecon) — see [Stage 1 · Passive Recon & Threat Intel](#web-eh-01). Then move to the active [recon workflow](#web-mth-04).
