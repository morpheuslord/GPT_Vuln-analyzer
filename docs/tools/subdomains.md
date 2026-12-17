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

## Scope and limits

Every candidate is resolved through the run context, which applies the scope guard to the addresses; a name that resolves outside the scope is counted under `GVA-SUB-SCOPE-001` and never contacted. Takeover detection fetches `/` over HTTPS (then HTTP) only for a name that resolved inside the scope and whose URL passes `check_target`, so takeover probing needs `*.example.com` in the scope's allow list; with an apex-only scope only DNS-based (NXDOMAIN) fingerprints are checked and the report says how many hosts were not fetched. Name servers of delegated subdomains are asked directly only when port 53 is allowed and their address is in scope.

Each resolved name, HTTP probe and direct name-server question waits on the scope's `limits.requests_per_second`, and at most `limits.max_hosts` hosts are fetched over HTTP. A large wordlist or CT result can therefore take a while at the default of 5 per second.

crt.sh answers are treated as hostile: the body is capped at 20 MB, broken or deeply nested JSON becomes a warning, at most 10 000 names are kept, and only valid A-label names strictly below the domain survive (wildcards are recorded separately, emails, spaces, Unicode names and look-alike suffixes are dropped).

Takeover checks are detection only. GVA never registers, claims or writes to anything.

## What the model may do

Classify lookalike names, reason about same-site impact of a takeover, and suggest labels. A suggested label becomes a fact only after resolution succeeds; `recheck` verifies a host claim against the resolved facts and a takeover claim against a vulnerable fingerprint fact.
