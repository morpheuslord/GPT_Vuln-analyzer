# Offline intel

GVA scores and enriches findings from a local SQLite snapshot at `<data_dir>/intel.db`. Analysis never downloads anything: `gva scan score`, the nmap CPE lookup and the rule drafting helper open this file read-only, and a missing or damaged file reads as "unknown", never as "safe".

## Commands

| Command | What it does |
|---|---|
| `gva intel update` | Download every source and load it. Each source succeeds or fails alone; a failed source keeps its previous data. Exit code 3 when any source failed. |
| `gva intel update -s kev -s epss` | Update only the named sources. |
| `gva intel update --url kev=https://mirror.example/kev.json` | Use a mirror for one source. Only `https://` URLs are accepted. |
| `gva intel status` | When each source was downloaded, how many records it holds, and whether it is stale or missing. `--json` gives the same as JSON. |

### Progress output

`gva intel update` shows what it is doing while it runs, on stderr, so the per-source summary on stdout stays clean for scripts. Each source reports its steps as it goes: which source of how many is running, the download (bytes so far, and the total when the server sends one), decompressing, parsing (announced before it starts, since a big feed can take a while), the record count once parsing finishes, and what was stored. A source that fails prints a warning and the run moves on to the next one.

The two slow sources show more detail:

- `nvd` shows pages done out of the expected total (and CVEs received so far), says whether it is a full load or an incremental update, announces each date window of an incremental update, and says how long it waits between pages (6 seconds without `NVD_API_KEY`) or before retrying after the server rate-limits it.
- `osv` shows archives done out of the number of ecosystems, and for each archive how many advisories it has read out of the total.

| Flag | Effect |
|---|---|
| `--progress bar` | Live bars and spinners (the default when stderr is a terminal). |
| `--progress plain` | One line per step and at most one count line per task every few seconds, with no colour or cursor movement; the default when stderr is not a terminal, so CI logs stay readable. |
| `--progress off` | No progress output; only the summary at the end. `--quiet` also turns it off. |
| `-v`, `--verbose` | Every progress update and GVA's own log messages. |
| `--no-color` | Plain, uncoloured text. |

The defaults come from the `[settings.progress]` table (or `GVA_PROGRESS__MODE`, `GVA_PROGRESS__PLAIN_INTERVAL`, `GVA_PROGRESS__TIMESTAMPS` and so on); the flags win for one run.

A source is stale when it is older than `intel_max_age_days` (setting `GVA_INTEL_MAX_AGE_DAYS`, default 7). Stale data is still used, but `score` adds a warning and lists the check as skipped.

## Sources

| Name | URL | Gives |
|---|---|---|
| `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CISA Known Exploited Vulnerabilities |
| `epss` | `https://epss.cyentia.com/epss_scores-current.csv.gz` | EPSS probability, percentile and score date |
| `nvd` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | CVE records, CVSS vectors, CWE ids and CPE ranges |
| `cwe` | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` | CWE names |
| `capec` | `https://capec.mitre.org/data/xml/capec_latest.xml` | CAPEC patterns and their CWE links |
| `attack` | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` | ATT&CK Enterprise techniques |
| `ctid` | `https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/c533ebed8f31549b1016c8f7de55e3051b70c7f5/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json` | CTID CVE to ATT&CK mappings for the CVEs in CISA KEV, pinned to one upstream commit |
| `exploitdb` | `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | Public exploit references (ids only, never exploit code) |
| `osv` | `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` | Fixed versions for PyPI, npm, Go, Maven, crates.io, RubyGems, NuGet and Packagist |
| `rules` | `https://github.com/<owner>/<repo>` (the list is `rules/sources.toml`) | Detection rules for `gva ingest` (SigmaHQ, OWASP CRS and others), pinned by commit |

`gva intel update -s rules` runs the same update as `gva rules update`, and `gva intel status` lists each installed rule source as `rules:<id>`. See [rule sources](ingest/rule-sources.md).

NVD is paged through its API. Without a key the updater waits 6 seconds between pages, as NVD asks; set `NVD_API_KEY` in the environment to page faster. The key is sent only as the `apiKey` header to NVD and is never written to the database or to error text. After the first full load, NVD updates are incremental (by last-modified date) and rejected CVEs are removed.

## The snapshot

Each source records its download time, the SHA-256 of what was downloaded, the record count, the URL and how many records were skipped as malformed. Every enriched value (`kev`, `epss`, `cvss`, `cwe`, `exploit_ref`, ATT&CK mappings) is reported with the source and snapshot date it came from, so a reader can tell a fresh KEV entry from a month-old one.

A CVE that is not in the snapshot (newer than the last download, or a typo) is reported as "unknown, requires lookup". It is never given a guessed score.

## Downloader safety

The feeds are third-party data and are treated as hostile:

- HTTPS only, including every redirect (at most 3).
- A hard cap on the downloaded size and, for gzip and zip, on the expanded size and member count, so a compression bomb fails that source only.
- XML is parsed with entity and DTD processing disabled (no XXE).
- The whole payload is parsed before anything is written; the rows for one source are then written in a single transaction, so a truncated or malformed feed leaves the previous data in place.
- Identifiers are shape-checked (`CVE-YYYY-NNNN`, `CWE-N`, `T1234.001`); anything else is counted as skipped. Free text is cut to 4000 characters and is only ever shown as quoted data.
- NVD stops after 1000 pages, so a server that keeps paging cannot keep the updater busy forever.
