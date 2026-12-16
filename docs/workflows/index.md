# Workflows

A workflow is a YAML file that chains tools into a run: `gva run workflow.yaml`. The same file
works from the CLI, the REST API, the TUI and CI. Four examples ship in `integrations/workflows/`:
external attack surface, daily CloudTrail triage, API triage from OpenAPI, and pcap batch.

## File format

```yaml
version: 1
name: external-attack-surface      # also the key for "diff against last run"
scope: ./scope.yaml                # path (relative to this file) or an inline scope
llm: { mode: blind-reveal, providers: [claude, openai], batch_hosts: 25 }
inputs: { domain: example.com }    # defaults; override with --input domain=other.example.com
env: [GVA_ENVIRONMENT]             # the only environment variables expressions may read
concurrency: 4                     # simultaneous tool invocations, all steps together
tool_concurrency: { tls: 2 }       # optional per-tool caps
steps: [ ... ]
report: { formats: [sarif, markdown], out_dir: ./gva-report, diff_against: last_run, fail_on: high }
state: ./.gva/state.db
```

Unknown keys are errors, so a typo fails fast with exit code 2.

### Steps

| Field | Meaning |
|---|---|
| `id` | Letters, digits and `_`; used in expressions as `steps.<id>.output`. |
| `tool` | A tool name from `gva tools`. |
| `with` | Tool inputs. May contain expressions. |
| `needs` | Steps to wait for. References like `steps.subs.output` add dependencies automatically. |
| `for_each` | A list (or an expression giving one). The step runs once per item with `item` bound. An empty list or `null` is a successful no-op. Anything else is an error. |
| `when` | Expression. A false result skips the step, and every step that depends on it. The text `false`, `0`, `no`, `off` counts as false, so `--input flag=false` behaves. |
| `retries` | Extra attempts after the first, with backoff. Scope, config and missing-install errors are never retried. |
| `timeout` | Seconds per attempt. |
| `continue_on_error` | Keep going after a failure. The error is still listed in the result. |
| `llm` | Per-step override: `off`, or `{mode, providers, batch_hosts}`. |

## Expressions

`${{ ... }}` holds a [JMESPath](https://jmespath.org) query over `inputs`, `steps.<id>.output`,
`item` and `env`. There is no Python evaluation. A value that is exactly one expression keeps its
type (a list stays a list); inside a longer string it becomes text. A missing path gives `null`.
Text that comes out of a tool is data and is never evaluated again.

`steps.<id>.output` is the tool's observation data as JSON. For a fan-out step it is the list of
those, one per successful item, in order.

## Scope and safety

Every step and every fan-out item passes `ScopeGuard` before the tool runs: the tool's safety tier
first, then (for non-passive tools) the item's primary target. A refused item is never retried and
never reaches `collect`. A non-passive step that fans out over more than `limits.max_hosts` items
is refused whole. Without a scope file only passive tools can run.

## LLM stages

Stage D (the deterministic part) runs per fan-out item. The LLM stages run once per step over that
step's combined evidence, chunked by `batch_hosts`; claims stay per host, port or record. Every
step writes into one ledger for the run. Use `llm: off` on wide fan-outs to control cost.

## State, cursors and diff

* `ingest` steps get their `cursor` from the state database and save the tool's
  `ingest.next_cursor` back. Cursors are committed only when the whole run finished without a
  failure, so an interrupted run re-reads the same data.
* Findings have stable fingerprints (tool, subject, rule). With `diff_against: last_run` the report
  marks findings new, unchanged or resolved. A failed run is not recorded, so it never becomes
  "last run". Hypotheses never enter the diff.
* In CI keep `./.gva/state.db` between runs with the CI cache or an artifact. A remote state
  backend is not supported yet.

## CI gate and exit codes

`fail_on` (info, low, medium, high, critical) gates on **new** findings in the states `AGREE`,
`DET_ONLY`, `DET_DISPUTED` and `LLM_ONLY_SUPPORTED`. `CONFLICT` findings gate only with
`fail_on_conflict: true`. Unverified LLM hypotheses never gate.

| Code | Meaning |
|---|---|
| 0 | Success, no new findings at or above `fail_on`. |
| 1 | New findings at or above `fail_on`. |
| 2 | Usage, config or scope error (bad YAML, cycle, unknown tool, out-of-scope target). |
| 3 | Runtime failure (a step failed without `continue_on_error`). |

## `gva run`

```
gva run WORKFLOW.yaml [-i KEY=VALUE]... [--scope FILE] [--state PATH] [--out-dir DIR]
        [--fail-on SEVERITY] [--fail-on-conflict] [--llm-mode MODE] [--providers LIST]
        [--allow-intrusive] [--dry-run] [--quiet] [--no-color]
```

`--dry-run` validates the file (cycles, expressions, tools, tiers) and prints the execution layers
without running anything. Flags override the same settings inside the file. `--input` values are
text; put lists in the file's `inputs:`.

An `mfa_token` input (from the API) is handed only to tools whose input model has that field, and
is never written to reports, state, events or expressions.

## Scheduling

GVA runs to completion and exits. Schedule it with cron, a CI schedule, n8n or a Kubernetes
CronJob, and keep the state file between runs.
