<!-- status: done -->
# Practice / Lab Mode {#web-mode-practice}

**Use this when you're hands-on in an authorised lab.** Goal: actually find and exploit the bug. Practice Mode leans on the "do it" sections of each topic page.

## Practice — the workflow {#web-mode-practice-flow}
1. Open **How to find it** and **Exploitation SOP** and keep them beside the lab.
2. **Reproduce the baseline first** (the simplest working case), then work the **payload / bypass tables** top to bottom.
3. Tick the **☐ checklist** on the page as you confirm each step.
4. Stuck? Read **Common mistakes & conflicts** first, then **Tools, commands & labs**.
5. **Capture evidence** as you go — the request/response and a screenshot.

> See the technique chained on a real target in [TryHackMe Machines](#web-thm) — each box has a *Reasoning chain* (what to check first and why).

## Practice — lab checklist {#web-mode-practice-checklist}
A generic loop that works for any topic:

☐ Find the input (param / header / cookie / body)
☐ Baseline trigger (prove the sink is reachable)
☐ Identify the filter, then the bypass that beats it
☐ Escalate (RCE / data exfil / privilege / account takeover)
☐ Note the fix (from **Prevention**) for your write-up
☐ Log what worked

**Where to practise (authorised):** PortSwigger Web Security Academy labs, and the **TryHackMe rooms cited at the bottom of each topic page**. Only ever test systems you're allowed to test.
