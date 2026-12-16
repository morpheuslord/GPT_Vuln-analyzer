# nmap

`gva scan nmap --target HOST [--profile N] [--ports 22,80,8000-8100] [--timeout-s 900] [--xml-file scan.xml]`

GVA runs the `nmap` binary with XML output, parses it with `defusedxml`, and turns each open port into facts
(`open_port`, `service_version`, `cpe`, `nse_script`, `os_match`). Rules then raise findings; the LLM (when enabled)
only argues about them.

## Profiles

| # | Name | Arguments | Tier | Root |
|---|------|-----------|------|------|
| 1 | Quick | `-Pn -sT -sV -T4 --top-ports 100` | safe_active | no |
| 2 | Standard | `-Pn -sT -sV -sC -T4 --top-ports 1000` | safe_active | no |
| 3 | Full TCP | `-Pn -sT -sV -p- -T4` | safe_active | no |
| 4 | Web services | `-Pn -sT -sV -T4 -p 80,443,8080,8443,8000,8888,3000,5000 --script=http-title,...` | safe_active | no |
| 5 | Vulnerability | `-Pn -sT -sV -T4 --script=vuln` | intrusive | no |
| 6 | Stealth SYN | `-Pn -sS -sV -T4 --top-ports 1000` | intrusive | yes |
| 7 | OS & service | `-Pn -sS -sV -O -T4` | intrusive | yes |
| 8 | Aggressive | `-Pn -A -T4` | intrusive | yes |
| 9 | UDP top | `-Pn -sU -sV -T4 --top-ports 50` | intrusive | yes |
| 10 | Deep audit | `-Pn -sS -sV -O -p- -T4 --script=default,vuln` | intrusive | yes |

Profiles 5-10 need `--allow-intrusive` **and** `allow_intrusive: true` in the scope file. Root profiles run through
`sudo -n` when GVA is not root (it never prompts); in a container use `--cap-add NET_RAW,NET_ADMIN`. A `--ports`
value replaces the profile's own port selection.

## Safety

* Host names are resolved first and the addresses are scope-checked; nmap only ever receives addresses.
* nmap is started without a shell, with `--` before the targets, so a target cannot become an option.
* Banners and NSE output are attacker-controlled. They are length-capped and reach models only through quarantine.
* `--xml-file` replays a recorded scan without running nmap. Hostile XML (DTDs, entities) is refused.

## Version to CVE candidates

When an intel CPE index is available, each versioned CPE yields candidates with `match_basis`, a confidence capped at
0.6 and a `backport_risk` (high when the banner names a distribution). KEV and EPSS come from the local intel store.
These are hints, not verdicts: NVD version data is unreliable. Without an index the tool says so and skips this step.

## Rules

| Rule | Meaning |
|------|---------|
| GVA-NMAP-001 | Cleartext service (telnet, FTP, rlogin, rsh, TFTP, VNC, SNMP) |
| GVA-NMAP-002 | Exposed admin or database service (RDP, SMB, WinRM, MySQL, Redis, Docker API, ...) |
| GVA-NMAP-003 | Default or anonymous access found by NSE |
| GVA-NMAP-004 | NSE vulnerability script reports `State: VULNERABLE` (or `LIKELY VULNERABLE`) |
| GVA-NMAP-005 | Version-based candidate that is on CISA KEV |
| GVA-NMAP-006 | Version-based candidate with EPSS of 0.5 or more |
| GVA-NMAP-007 | Old product version (the distribution may have patched it) |

## What the LLM may do

Argue that a candidate is a backport false positive, describe exposure context, and suggest deterministic follow-ups.
It never creates a CPE or CVE; verdicts are per (host, port, finding).
