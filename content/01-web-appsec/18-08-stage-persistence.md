<!-- status: done -->
## WEB-EH-08 · Stage 8 — Persistence / Maintaining Access {#web-eh-08}

> ⚠ **LAB / authorised red-team only.** Persistence changes the target's configuration — do it **only** when the Rules of Engagement explicitly allow it, log every change, and remove it all at the end. <span class="tag">`[ToolArsenal]`</span>
> **Goal** keep a reliable way back in so you can demonstrate real-world attacker dwell time — a red-team objective, usually out of scope for a standard vuln assessment.

| Tool / technique | Access | What it's for | Necessary step |
|---|---|---|---|
| **Meterpreter persistence** | `FREE` ⚠ | re-connecting agent on a host | use a persistence module (document it for cleanup) |
| **cron / systemd / Scheduled Tasks / Run keys** | built-in ⚠ | OS-native re-execution | add a callback entry; note it in the change log |
| **SSH authorized_keys** | built-in ⚠ | key-based re-entry on Linux | append your public key (authorised hosts only) |
| **Web shell** | — ⚠ | re-entry via the web app | drop a minimal, access-controlled shell; remove after |
| **C2 frameworks** — [Sliver](https://github.com/BishopFox/sliver) / [Covenant](https://github.com/cobbr/Covenant) / [Empire](https://github.com/BC-SECURITY/Empire) | `FREE` ⚠ | managed implants, beaconing, tasking | stand up a listener; beacon on a slow interval to blend in |
| **[chisel](https://github.com/jpillora/chisel) / [ligolo-ng](https://github.com/nicocha30/ligolo-ng)** | `FREE` `CLI` ⚠ | tunnels that keep a route open | forward a port back through the foothold |

> **Red-team discipline:** every implant, key, task and account you add goes in a **cleanup list** so nothing is left behind. Blend with normal traffic (long beacon intervals, common ports) to test the blue team honestly — never to actually hide from the client.

**Next:** use the foothold to reach more of the estate — [Stage 9 lateral movement](#web-eh-09).
