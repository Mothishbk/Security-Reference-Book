<!-- status: done -->
## WEB-EH-10 · Stage 10 — Covering Tracks & Reporting {#web-eh-10}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** restore the environment and, above all, **deliver the report**. For an ethical engagement, stage 10 is *cleanup + documentation* — not evading the client.

### Cleanup (authorised engagements)
Remove everything you introduced, using the change log you kept in stages 8–9:
- delete implants, web shells, added accounts, SSH keys, scheduled tasks, tunnels;
- restore any config you altered;
- hand the client a list of what was changed and when.

> **"Covering tracks" in a real test ≠ hiding from the client.** In a red team you may test whether the blue team *detects* you (minimising noise, timestomping, log awareness) — but you always disclose it afterward. You never destroy the client's logs or hide activity from them.

| Tool / technique | Access | Purpose (red-team detection test only) |
|---|---|---|
| log review / `last`, Event Viewer | built-in | understand what your actions logged |
| timestomp (Meterpreter) | `FREE` ⚠ | test whether file-time tampering is noticed |

### Reporting — the real deliverable
This is what the client pays for. Reuse the SRB's own templates:
- **Findings:** each with evidence, reproduction steps, and a **CVSS** vector.
- **Risk-ranked** (Critical → Info), with clear remediation and a retest plan.
- Executive summary for leadership + technical detail for engineers.

| Tool | Access | What it's for |
|---|---|---|
| **[CVSS calculator](https://www.first.org/cvss/calculator/3.1)** (FIRST.org) | `FREE` | consistent severity scores |
| **[Dradis](https://dradisframework.com) / [Faraday](https://faradaysec.com) / [Serpico](https://github.com/SerpicoProject/Serpico)** | `FREE` | collaborate on findings & generate the report |
| **[Engagement toolkit](#web-mth-03)** | — | scope/RoE checklist, finding template, ready CVSS vectors, report skeleton, safe-proof rules, retest |

> **The whole point of the 10 stages** is a clear, reproducible, *authorised* story from "public data" to "here's exactly what's wrong and how to fix it." Benign proof throughout; the report is the product.

**Loops back to:** [Stage 1](#web-eh-01) for the next engagement · [Web testing method (WSTG)](#web-mth-01) · [Host-to-root phases](#web-mth-02).
