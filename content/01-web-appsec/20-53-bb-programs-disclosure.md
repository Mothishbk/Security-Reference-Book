<!-- status: done -->
## WEB-BB-03 · Programs & responsible disclosure {#web-bb-03}

> <span class="tag">`[BugBounty]`</span> · **Goal** pick where to hunt and how to report so your effort actually pays. *Source: course notes [[R1]](#web-ref-01).*

### Where to start (and where not to)
- **Don't start on HackerOne / Bugcrowd.** They're crowded and competitive for beginners.
- **Start with responsible-disclosure programs** — a company's own "report a vulnerability" / security.txt path. Less competition, good for building a track record.
- **[OpenBugBounty](https://www.openbugbounty.org)** — use it to report a bug to a company that has **no** responsible-disclosure program.
- **[Zerocopter](https://www.zerocopter.com)** — platform for **private** disclosure programs.
- A **responsible disclosure program** = the company's standard "please report bugs here" (no/low bounty); a **bug bounty program** = pays per valid finding.

### Reporting so it lands
Impact is what gets you paid. A good report has:
- the exact request and response (for IDOR: account A's request, account B's response),
- the exact data exposed,
- the **real-world impact** spelled out,
- clear reproduction steps.

### Small edges that find more
- **Test in every language** — switch the site/app language and retry; look for keywords like "monetary", payment, invoice flows that only appear in some locales.
- **User-Agent Switcher** (browser extension) — some apps serve different content/flows per device.
- Read **3–5 public disclosure reports a day** — pattern-matching other people's bugs is the fastest way to learn what to look for.

> **Ethic:** stay inside the program's scope and rules. Prove the issue with a benign PoC and stop — never pivot into real user data to "show impact."

**Next:** the one bug to master first — the [IDOR 30-minute playbook](#web-bb-04).
