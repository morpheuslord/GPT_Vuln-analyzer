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
| `--quiet`, `--no-color` | Only errors; plain output. |

`gva run WORKFLOW` runs a workflow file; see [Workflows](../workflows/index.md) for its options.

`gva ingest SOURCE` reads logs from a folder or a cloud bucket, read-only; see [Ingest](../ingest/index.md).

## Scope, findings and reports

- `gva scope check TARGET --scope FILE` says whether a target is in scope and why.
- `gva findings list --run ID [--status STATE] [--min-severity SEV]` lists one run's findings.
- `gva findings diff --run ID` compares a run with the run before it.
- `gva report --run ID -o FORMAT [--out-dir DIR]` writes reports for a stored run again.

## Interfaces

- `gva serve [--host 127.0.0.1] [--port 8000] [--cors-origin URL] [--print-openapi FILE]` starts the [REST API](api.md). Binding anything but loopback needs `GVA_API_TOKEN`.
- `gva tui [--theme dark|light]` opens the [terminal UI](tui.md).
- `gva gui [--port 8000] [--no-browser]` serves the [web UI](web.md) on 127.0.0.1.

Plugins add their own commands through the `gva.cli` entry-point group, the same way the commands above are added.
