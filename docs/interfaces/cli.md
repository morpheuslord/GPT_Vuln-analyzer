# CLI

`gva` is the command-line entry point. Every command shares the same exit codes:

| Code | Meaning |
|---|---|
| 0 | Finished, and nothing at or above `--fail-on` is new. |
| 1 | New findings at or above `--fail-on` (or a CONFLICT finding with `--fail-on-conflict`). |
| 2 | Usage or scope error: a bad option, a target outside the scope, a broken scope file. |
| 3 | Runtime failure: a tool or the run itself failed. |

Run `gva --help` or `gva <command> --help` for the full option list of any command.

## Running tools

`gva tools` lists every installed tool with its safety tier.

`gva scan TOOL` runs one tool:

```bash
gva scan dns --target example.com --scope scope.yaml -o sarif -o markdown
```

| Option | What it does |
|---|---|
| `--target` | Value for the tool's primary input (host, URL, file and so on). |
| `-i, --input KEY=VALUE` | Any other tool input; repeatable. |
| `--findings FILE` | Findings JSON, for tools that work on findings rather than targets. |
| `--scope FILE` | Scope YAML. Without one, the target alone is in scope. |
| `--allow-intrusive` | Permit tools and probes in the intrusive tier. |
| `--llm-mode` | `blind-reveal` (default), `seeded` or `off`. `off` runs the deterministic analysis only. |
| `--providers` | Comma-separated LLM providers (`openai`, `claude`, `gemini`, `ollama`) or `all`. |
| `-o, --output` | Report format: `json`, `sarif`, `markdown`/`md` or `html`; repeatable. |
| `--out-dir` | Where reports are written (default `gva-report`). |
| `--fail-on SEVERITY` | Exit 1 when a new finding is at or above this severity. |
| `--fail-on-conflict` | CONFLICT findings also count for `--fail-on`. |
| `--state FILE` | Findings database (default from settings). |
| `--progress MODE` | Live progress on stderr: `auto` (default: bars on a terminal, plain lines otherwise), `bar`, `plain` or `off`. |
| `-v, --verbose` | Show every progress event, each finding as it is found, and GVA's log messages. |
| `--quiet`, `--no-color` | Only errors (and no progress); plain output. |

`gva run WORKFLOW` runs a workflow file; see [Workflows](../workflows/index.md) for its options.

`gva ingest SOURCE` reads logs from a folder or a cloud bucket, read-only; see [Ingest](../ingest/index.md).
Rule flags: `--rules-dir PATH` (repeatable; `--sigma-dir` is an alias), `--disable-rule ID`,
`--rule-option ID.key=value`, `--format-map 'GLOB=FORMAT'`, `--list-rules` and `--no-prompt`.

`gva rules` manages detection rules and their sources; see [Rule sources](../ingest/rule-sources.md).

| Command | What it does |
|---|---|
| `gva rules update [SOURCE...] [--latest] [--offline] [--verbose]` | Fetch the source list and rule sources over HTTPS and load them. |
| `gva rules list [--source --format --level --logsource --search --enabled/--disabled --json]` | List rules. |
| `gva rules show RULE_ID [--json]` | One rule with its provenance, credit and overrides. |
| `gva rules check PATH... [--format F]` | Validate your own rule files. |
| `gva rules credits [--json]` | Installed sources with credit, licence, repository and commit. |
| `gva rules sources` | Listed, installed and enabled sources. |
| `gva rules source add\|remove\|enable\|disable` | Manage your own sources. |
| `gva rules log [--tail N --kind K --source S --level L --json]` | Read the rules log. |

## Live progress

`gva scan`, `gva run`, `gva ingest` and `gva intel update` all take the same progress options and
show what they are doing on stderr while stdout keeps only the report or table:

| Option | What it does |
|---|---|
| `--progress MODE` | How progress is shown: `auto`, `bar`, `plain` or `off`. `auto` (the default, unless settings say otherwise) draws live bars when stderr is a terminal and prints plain lines in CI logs and pipes. |
| `-v, --verbose` | Every event: each host, feed or object, each finding as it is found, every provider event, and GVA's INFO logs. |
| `--quiet` | Only errors; progress is off. |
| `--no-color` | No colour. |

The defaults come from `[settings.progress]` or `GVA_PROGRESS__*`; flags win for one run. See
[Live progress](../concepts/progress.md) for the modes, the settings and the event format.

## What was analysed

After the findings, `gva scan`, `gva run` and `gva ingest` print what each tool read: a summary,
the counts behind it (objects, files, hosts, records, formats, time range) and a few sample lines
with secrets masked. A run with no findings prints no empty table; each report reads
`No findings in <tool> on <subject>: <summary>`, and a dry run adds `Dry run: nothing was stored`.
The last line is still `run <id>: N findings, M new`.

| Option | What it does |
|---|---|
| `--coverage` / `--no-coverage` | Show or hide the block for this run (default: `[settings.coverage].show`). |
| `-v, --verbose` | Also show every sample line, up to five. |
| `--quiet` | Hides it, with everything else but errors. |

Reports written with `-o` carry the same section. See [What was analysed](../concepts/coverage.md)
for the settings (`GVA_COVERAGE__*`) and how sample lines are cleaned.

## Scope, findings and reports

- `gva scope check TARGET --scope FILE` says whether a target is in scope and why.
- `gva findings list --run ID [--status STATE] [--min-severity SEV]` lists one run's findings.
- `gva findings diff --run ID` compares a run with the run before it.
- `gva report --run ID -o FORMAT [--out-dir DIR]` writes reports for a stored run again.

## Interfaces

- `gva serve [--host 127.0.0.1] [--port 8000] [--cors-origin URL] [--print-openapi FILE]` starts the [REST API](api.md). Binding anything but loopback needs `GVA_API_TOKEN`. On start it prints on stderr where it listens and that each run streams its progress at `GET /runs/{id}/events`.
- `gva tui [--theme dark|light]` opens the [terminal UI](tui.md); its Progress view (`2`) shows a run live.
- `gva gui [--port 8000] [--no-browser]` serves the [web UI](web.md) on 127.0.0.1 and prints its address on stderr.

Plugins add their own commands through the `gva.cli` entry-point group, the same way the commands above are added.
