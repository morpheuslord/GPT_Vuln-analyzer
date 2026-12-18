# score

Safety tier: `passive`. It reads the findings you give it and the local intel snapshot; it never contacts a target. Every score is computed in code. A model may explain the result, but it never supplies a CVE, CWE or ATT&CK id, a score or a count.

## Inputs

| Way in | Example | Meaning |
|---|---|---|
| `--cve` | `gva scan score --cve CVE-2021-44228 --cve CVE-2022-22965` | Score CVE ids directly. Repeatable; commas also separate. `--target` fills the same field. |
| `--findings FILE` | `gva scan score --findings out.json` | Score the findings in a `FindingSet` JSON file. |
| `--run ID` | `gva scan score --run 3f2a...` | Score the findings recorded for an earlier run in the findings database. Cannot be combined with `--findings`. |
| `-i cpes=...` | `-i cpes=cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*` | CPE 2.3 strings to look up as CVE candidates. An escaped comma (`\,`) inside a CPE is not a separator. |
| `-i asset=...` | `-i 'asset={"mission_wellbeing": "high", "per_subject": {"db.example.com": "high"}}'` | How much the systems matter (SSVC Mission & Well-being: `low`, `medium`, `high`). |

CVE ids and CPE strings are shape-checked; a malformed one is an input error. From findings only the structured fields are read (`cves`, `cwe`, `rule_id`, `severity`, `subject`). A CVE id that appears only in a title or summary is ignored, and titles travel to a model only as quarantined text.

## What code decides

For each finding (or each CVE given directly) the tool writes facts side by side, never collapsed into one number:

| Fact | Content |
|---|---|
| `cvss` | Base score and severity computed from the stored NVD vector (CVSS 3.0, 3.1 or 4.0), with the snapshot date. If NVD states a different score, a warning says so. |
| `kev` | Listed or not, and the KEV snapshot date. |
| `epss` | Probability, percentile and score date. |
| `cwe`, `exploit_ref`, `attack_mapping` | CWE ids, ExploitDB ids and CTID ATT&CK mappings for the CVE. |
| `unknown_cve` | The CVE is not in the snapshot: "unknown, requires lookup". |
| `ssvc_input` | The four SSVC decision points, which of them were assumed, and the outcome. |
| `intel_age` | Whether intel was available, its age, and which sources are stale or missing. |

SSVC uses the CISA coordinator decision table:

- **Exploitation**: `active` when KEV lists the CVE (KEV always wins over EPSS); `public poc` when ExploitDB has a reference or EPSS is at least 0.5; otherwise `none`.
- **Automatable** and **Technical Impact**: from the CVSS vector (network, low complexity, no privileges, no user interaction means automatable; high confidentiality and integrity impact means total).
- **Mission & Well-being**: from `asset`; when nobody said, `medium` is assumed.

A missing decision point gets the higher-risk value and is listed as assumed in the finding description and in the `ssvc_input` fact. The outcome maps to severity: `Act` critical, `Attend` high, `Track*` medium, `Track` low. The result is one `SCORE-SSVC` finding per item. Its severity is never lower than the upstream finding's own severity, and a missing value is never treated as zero. Confidence drops with every assumed input.

### Findings without a CVE

A finding such as "HSTS missing" has no KEV, EPSS or NVD data. The tool looks its scoring defaults up in `rule_defaults.toml`: first by rule id, then by CWE (the rule's CWE, else the finding's), then a generic entry. Defaults can give a CWE, the SSVC values and a CVSS 4.0 vector, which is scored in code and shown as a `cvss` fact with the basis "rule default" or "cwe default". Every value from the table is listed as assumed, because it is a default, not evidence. With nothing known at all, every decision point is a conservative guess, so the result is at least `Track` (low) and can reach `Act` (critical) when the defaults and mission say so.

A CVE given directly that is not in the NVD snapshot is not scored unless KEV lists it; otherwise a warning says it needs a lookup.

### CPE candidates

A CPE is matched against the NVD version ranges in the snapshot. Each match is a `candidate_cve` fact with a confidence: 0.9 inside a stated range, lower for an unbounded entry, a version with a distribution suffix (a likely backport) or a range bound that could not be parsed. Candidates are hints. They produce one informational `SCORE-CANDIDATES` finding with confidence at most 0.5 and are never listed as confirmed CVEs.

## Settings

Every SSVC guess the tool makes can be changed. Put them in the config file or the environment:

```toml
[settings.scoring]
epss_poc_threshold = 0.5      # EPSS at or above this counts as a public proof of concept
default_mission = "medium"    # low, medium or high; unset means medium, marked as assumed
rule_defaults = "my-defaults.toml"  # replaces the shipped per-rule and per-CWE defaults
```

The same names work as `GVA_SCORING__EPSS_POC_THRESHOLD`, `GVA_SCORING__DEFAULT_MISSION` and `GVA_SCORING__RULE_DEFAULTS`. A mission given for one run with `--input asset=...` beats `default_mission`. A defaults file follows the layout of the shipped `rule_defaults.toml`.

## What the model may do

Explain the priority, and draft a detection rule with the `draft_rule` helper (at most 3 calls per run). The model fills a typed draft for Sigma, Suricata or YARA; code renders the rule text, so draft fields cannot break out of it. ATT&CK tags are kept only when the technique exists in the snapshot. The answer reports how far validation got:

| Level | Meaning |
|---|---|
| `NONE` | Not even structurally checked. |
| `STRUCTURAL` | The rule text has the right shape; no validator was available. |
| `SYNTAX` | The real validator (pySigma, `suricata`, `yara`) accepted it. |

Syntax-valid does not mean the rule detects anything; test it before deploying. A model claim that disagrees with a score is never verified.

## Limits

At most 1000 CVE ids, 200 CPEs, 5000 items per run, 50 CVEs per finding and 25 candidates per CPE; anything over a limit is reported in a warning.
