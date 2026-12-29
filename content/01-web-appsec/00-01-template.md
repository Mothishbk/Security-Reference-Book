## Template & how to add a topic {#web-template}

The book has two page templates. Sections always appear **in the order below**, so you always know where to look.

- **Topic template**: for every vulnerability or attack (SQLi, XSS, SSRF…). All 14 sections are always present. If no source covers a section, it says **GAP**, so missing material is visible rather than hidden.
- **Concept template**: for foundations and reference pages (CIA, SOP, OWASP…). It uses only *At a glance · Key ideas · Interview Q&A · Revision box · Common mistakes & conflicts · Related topics · Sources*, plus any topic section that has real content.

**Topic template sections**

| # | Section | What goes in it | Mainly for |
|---|---|---|---|
| 1 | **At a glance** | One-line definition · *Think of it like* (analogy) · *Maps to* (analogy → technical terms) · OWASP / CWE placement | Notes, interview |
| 2 | **How it works** | The mechanism, types / variants, key terms | Notes, cert |
| 3 | **Impact** | What an attacker gains (confidentiality, integrity, availability, RCE) | Interview, reporting |
| 4 | **Where to look** | Inputs, features and signals that suggest the bug | Lab, SOP |
| 5 | **How to find it** | Black-box steps · white-box (code review) steps | Lab, SOP |
| 6 | **Exploitation SOP** | Numbered steps + payload table (payload → purpose → expected result) | Lab, SOP |
| 7 | **Vulnerable vs secure code** | Side-by-side code from the sources | Code review, interview |
| 8 | **Prevention** | Primary fix first, then defence-in-depth layers | Interview, reporting |
| 9 | **Tools, commands & labs** | Tools, exact commands, labs / rooms practised | Lab |
| 10 | **Interview Q&A** | Model answers (~1 minute spoken) | Interview |
| 11 | **Revision box** | ≤10 one-line facts + ☐ checklist | Cert, last-minute revision |
| 12 | **Common mistakes & conflicts** | Traps, misconceptions, ⚠ conflicts between sources | All |
| 13 | **Related topics** | Links to the topics this one connects to, and why | Navigation |
| 14 | **Sources** | File names this page was built from | Traceability |

## Topic ID scheme

`<STREAM>-<FAMILY>-<NN>`, for example `WEB-INJ-01` = Web stream · Injection family · topic 01.

| Family code | Part |
|---|---|
| FND | Part 1 · Foundations |
| MTH | Part 2 · Methodology & Recon |
| INJ | Part 3 · Injection |
| SRV | Part 4 · Server-side |
| CLI | Part 5 · Client-side & Browser |
| IAM | Part 6 · Identity, Access & APIs |
| LOG | Part 7 · Logic & Emerging |
| SOP / INT / REV / APP | Parts 8–10 and Appendices |

A future stream gets its own code (e.g. `NET` for Network Pentest) and its own families, but the **same 14 sections**.

## How to add or update a topic

1. **Find the home.** Search the [Book index](#web-index) for the topic. If it already exists, *update* that page. Never make a second copy.
2. **New topic?** Pick the Part (family) and the next free ID, e.g. `WEB-INJ-11`.
3. **Copy the blank template** below into a new file named `<part>-<nn>-<slug>.md` in the stream folder.
4. **Fill each section only from the new source.** Where the new source adds nothing, keep the existing text. Where it says nothing at all, write **GAP**.
5. **Dedup.** If a fact is already on another page, link to that page instead of repeating it.
6. **Conflicts.** If the new source disagrees with the book, keep both versions, explain why they differ (version, tool, environment, outdated) and add a row to the [Conflicts log](#web-app-02).
7. **Link.** Add the new page under *Related topics* on at least two existing pages, and theirs on the new one.
8. **Register the source** in [Source register](#web-app-01).
9. **Log the change** in [Change log](#web-app-03) (date · page · what changed · source).
10. **Rebuild.** Run `tools/build_book.py` to regenerate the Word file and the OneNote import script, then re-import the section.

## Blank template (copy this)

```text
<!-- status: done | partial | planned -->
## WEB-XXX-NN · Topic name {#web-xxx-nn}

### At a glance
**Definition:** …
**Think of it like:** …
**Maps to:** …
**Placement:** OWASP 2025 … (2021 …) · CWE …

### How it works
### Impact
### Where to look
### How to find it
**Black-box:** …
**White-box:** …
### Exploitation SOP
| # | Payload / action | Purpose | Expected result |
|---|---|---|---|
### Vulnerable vs secure code
### Prevention
### Tools, commands & labs
### Interview Q&A
### Revision box
### Common mistakes & conflicts
### Related topics
### Sources
```
