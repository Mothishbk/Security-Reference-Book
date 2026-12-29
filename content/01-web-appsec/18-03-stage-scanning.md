<!-- status: done -->
## WEB-EH-03 · Stage 3 — Scanning {#web-eh-03}

> <span class="tag">`[ToolArsenal]`</span> · **Goal** for each live host, find **open ports, the service on each, and its version**. This is the map everything else is built on.

| Tool | Access | What it's for | Necessary step |
|---|---|---|---|
| **[Nmap](https://nmap.org)** | `FREE` `CLI` | the default port/service/OS scanner | `nmap -sC -sV -p- -oA scan target` (all ports, default scripts, versions, save output) |
| **[Masscan](https://github.com/robertdavidgraham/masscan)** | `FREE` `CLI` | internet-speed port sweep of huge ranges | `masscan -p1-65535 10.10.0.0/16 --rate 10000` then Nmap the hits |
| **[RustScan](https://github.com/RustScan/RustScan)** | `FREE` `CLI` | very fast port find, auto-hands-off to Nmap | `rustscan -a target -- -sC -sV` |

**Key Nmap flags worth memorising**
- `-p-` all 65535 ports · `-sV` version detection · `-O` OS detection · `-sC` default scripts · `-sU` UDP · `-Pn` skip host-discovery (host blocks ping) · `-oA name` save in all formats.

> **Pace & stealth:** `-T4` is fine for labs; drop to `-T2`/`--max-rate` on production or red-team so you don't trip IDS or overwhelm fragile services. Always confirm the range is in scope first.

**Output discipline:** always `-oA` — grep the results in later stages with the skills from [WEB-BAS-01](#web-bas-01). **Next:** [Stage 4 enumeration](#web-eh-04) digs into each open service.
