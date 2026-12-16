# subdomains

Safety tier: `safe_active`. Certificate Transparency lookups are passive; resolution and takeover probes contact the target. With `resolve: false` only crt.sh is contacted.

## Inputs

| Field | Default | Meaning |
|---|---|---|
| `domain` | required | Bare domain. |
| `use_ct` | `true` | Names from crt.sh (wildcards stripped, deduplicated, anything outside the domain dropped). |
| `use_wordlist` / `wordlist` | `true` / bundled | Labels from `gva/data/wordlists/subdomains.txt` or your own file. |
| `permutations` | `false` | AlterX-style variants of CT names (environment words, number steps). |
| `resolve` | `true` | Confirm names through DNS. Without it the report lists candidates only. |
| `probe_takeover` | `true` | Match CNAME chains against the takeover fingerprint table. |
| `llm_candidates` | `[]` | Model-suggested labels. Cleaned, capped at 50, and only counted if DNS confirms them. |
| `previous_names` | `[]` | Names from earlier runs, so suggestions are not repeated. |
| `max_candidates` | `2000` | Hard cap on names resolved. |

## Rules

| Rule | Meaning |
|---|---|
| `GVA-SUB-TAKEOVER-001` | HIGH. The CNAME points at a service and its answer matches that service's "unclaimed" fingerprint (or the target is NXDOMAIN for NXDOMAIN-type services). |
| `GVA-SUB-TAKEOVER-002` | LOW. Fingerprint is an edge case upstream: check manually. |
| `GVA-SUB-DANGLING-001` | LOW. CNAME to a name that does not exist, no known service. Hygiene, not a takeover claim. |
| `GVA-SUB-DANGLING-002` | Delegation to a name server that does not exist (HIGH) or does not serve the zone (MEDIUM). |
| `GVA-SUB-WILDCARD-001`, `GVA-SUB-SCOPE-001` | Context: wildcard DNS, names resolving outside the scope (not contacted). |

No takeover is claimed without a fingerprint match. Services marked not vulnerable upstream are never reported. A-records pointing at cloud addresses are never flagged: in the wild, takeovers are overwhelmingly CNAME-to-service. GVA reports; it never claims a resource.

The fingerprint table in `gva/data/takeover_fingerprints.json` is a hand-entered subset of can-i-take-over-xyz. Resync it with upstream before a release.

## What the model may do

Classify lookalike names, reason about same-site impact of a takeover, and suggest labels. A suggested label becomes a fact only after resolution succeeds; `recheck` verifies a host claim against the resolved facts and a takeover claim against a vulnerable fingerprint fact.
