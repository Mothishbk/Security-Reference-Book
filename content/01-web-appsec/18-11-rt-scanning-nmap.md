<!-- status: done -->
## WEB-RT-01 · Scanning deep-dive & nmap cookbook {#web-rt-01}

> <span class="tag">`[RedTeam]`</span> · *Red-team / network depth for the [10-Stage arsenal](#web-part-18).* **Goal** map live hosts, open ports, services and versions. Extends [Stage 3 Scanning](#web-eh-03). *Source: course notes + mindmap/screenshots [[R1]](#web-ref-01).*

### Scanning tools
| Tool | Interface |
|---|---|
| **Zenmap** | Nmap GUI |
| **[Nmap](https://nmap.org)** | CLI (the default) |
| **Hping3** | CLI (custom packet crafting) |
| **Nc (netcat)** | CLI — see [WEB-BAS-02](#web-bas-02) |
| **NetScanTools Pro** | GUI (commercial) |
| **Metasploit** | CLI / GUI |
| **Fing** | mobile GUI |

### Port & service discovery — the taxonomy *(transcribed from the course mindmap)*
- **TCP scanning**
  - Open / Full / Connect scan (full 3-way handshake)
  - Stealth / Half-open scan (`-sS`, SYN then reset)
  - Third-party / spoofed technique → **IDLE / IPID scan** ("zombie" scan, `-sI`)
- **UDP scanning** (`-sU`)
- **SCTP scan** → SCTP INIT scan, SCTP COOKIE-ECHO scan
- **IPv6 scanning** (`-6`)
- **SSDP scanning** (UPnP discovery)

### nmap cookbook *(exact commands from the course screenshots)*
~~~~bash
# Host discovery (is it up?) — no port scan, echo-request probe
sudo nmap -sn scanme.org -R -n -PE

# Full scan: OS + versions + SYN-stealth, all ports, save output
nmap -O -sV -sS -p 1-65535 10.0.2.8 -Pn -R -n -oN scanresult.txt

# Vulnerability scan with NSE
nmap -sV -sC --script vuln -oN blue.nmap 10.10.73.63
~~~~

**Flag reference:** `-sn` no port scan · `-sS` SYN-stealth · `-sV` versions · `-O` OS detect · `-sC` default scripts · `-p-`/`-p 1-65535` all ports · `-Pn` skip host-discovery · `-n` no DNS · `-R` reverse-DNS · `-oN` normal output file · `-6` IPv6.

### Firewall / IDS evasion
~~~~bash
# Slow timing + fragmentation + tiny MTU to slip past filters
nmap 10.0.2.8 -p 80 -T1 -R -n -Pn -f -mtu 8
~~~~
`-T1` very slow (sneaky) · `-f` fragment packets · `-mtu 8` tiny fragments · `-Pn` assume up (host blocks ping). **Try [Scapy](https://scapy.net)** for hand-crafted packets when you need finer control than nmap.

> ⚠ **Pace it.** `-T1`/`-f` are for evading controls on authorised tests; on fragile or production hosts, slow scans and avoid aggressive timing.

**Next:** put it together on a real box — the [Blue walkthrough](#web-rt-02).
