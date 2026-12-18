# Terminal UI

`gva tui` opens a full-screen terminal app built with Textual. It runs in-process: it calls the
same `Runner` and `WorkflowEngine` as the CLI and the API, and contains no analysis logic.

Install the extra first: `pip install 'gpt-vuln-analyzer[tui]'`.

```
gva tui [--theme dark|light] [--state PATH] [--no-color]
```

It needs an interactive terminal. In scripts and CI use `gva scan` or `gva run`; `gva tui` exits
with code 2 when stdin or stdout is not a TTY.

## Views

| Key | View | What it does |
|---|---|---|
| `1` | Launch | Pick a tool or workflow, fill its inputs, set scope file, providers and LLM mode. Intrusive tools stay blocked until "Allow intrusive checks" is ticked. Tools whose extra or binary is missing are listed with the reason and cannot be started. |
| `2` | Progress | A grid of stages (D Q B R V A O) against providers, fed live by run events. Under it, the current activity and a task list: a bar per task with a known size (hosts, sources, bytes, batches), a spinner while the size is unknown, the item being worked on, and finished tasks folded into one line. An event log underneath keeps stage messages, warnings, errors and provider results, plus one line per finished task. When the run ends, the result line is followed by what each tool analysed ("No findings in ..." when nothing was found), following `[settings.coverage]`. See [Live progress](../concepts/progress.md) and [What was analysed](../concepts/coverage.md). |
| `3` | Ledger | Findings on the left. On the right, two statements side by side: what the rules saw and what the models argued, with the reconciliation glyph between them. |
| `4` | Diff | New, unchanged and resolved findings against the previous run of the same name. Hypotheses are never part of the diff. |
| `5` | Scope | Check a target against a scope file before running anything. |
| `6` | Intel | Age of the offline intel snapshots; older than 7 days is marked stale. |

## Keys

| Key | Action |
|---|---|
| `1` to `6` | Switch view |
| `ctrl+r` | Run the highlighted tool or workflow |
| `escape` | Cancel the running run; close the ledger filter or the help |
| `up`, `down`, `j`, `k` | Move through lists |
| `e` | Ledger: show the evidence behind a finding |
| `h` | Ledger: switch between findings and hypotheses |
| `d` | Ledger: cycle the reconciliation-state filter |
| `/` | Ledger: filter by subject or title |
| `r` | Intel: reload |
| `t` | Switch between the dark (harbour) and light (chalk) theme |
| `?` | Help |
| `ctrl+p` | Command palette: every action above, by name |
| `q` | Quit |

## Scope

A tool run gets the same checks as `gva scan`. With a scope file, the file is the scope; without
one, the tool's main input becomes a one-target scope. The main input is checked against the
scope before the run starts, the safety tier is checked by the runner, and the tool checks every
address it resolves. Passive tools send nothing to a target, so their main input (a profile, a
file) is not treated as one. A workflow takes its scope, providers and LLM mode from its own file;
the launcher refuses to start one while those fields are filled in, rather than ignore them.

## MFA codes

Runs started from the TUI are not interactive: a tool cannot read the keyboard while the TUI owns
the terminal. When a tool declares an `mfa_token` input, the launcher shows no plain field for it.
Pressing `ctrl+r` opens a masked prompt instead; the code is typed there and passed to the tool as
its `mfa_token` input. If the field is optional, leave the prompt empty to run without one, and
`escape` cancels the run. If a run (or a workflow step) still stops because it needs a code, the
prompt opens again and the run starts again with the code once you enter it.

The code is held as a secret from the moment you press enter. It is never shown, logged, put in a
notification or written to disk, and if a tool echoes it in an event or an error, the TUI shows
`[redacted]` in its place. Do not type it into a workflow's `key=value` inputs; the launcher refuses
that and points you to the prompt.

## Reading the ledger

Findings are ordered by the deterministic severity, never by what a model said about its own
confidence. Each state has a glyph and a word, so colour is never the only signal.

| Badge | Meaning |
|---|---|
| `◆ agree` | Rules and models agree |
| `■ rules only` | Only a rule fired |
| `◪ rules disputed` | A model disputed a rule with a cited fact; the rule result stands |
| `◇ models only, supported` | A model found it and a deterministic re-check confirmed it |
| `◌ hypothesis` | A model raised it without confirmation. Shown only under `h`, never counted as a finding |
| `⚑ conflict` | Rules and models disagree. Abstained; a person should look |

Model confidence is shown as the model reported it and labelled uncalibrated.

## Safety of what is shown

Everything a target, a log line or a model can influence is shown literally. ANSI and OSC escape
sequences, control characters and bidi or zero-width characters are removed, text is length
capped, and nothing is parsed as markup, so `[bold red]x[/]` in a banner appears exactly like that.

## Limits

- One run at a time. A second `ctrl+r` while one is running is refused.
- Only MFA codes are asked for in a prompt. A tool that needs any other answer at run time fails
  with the usual "prompt required" error; run it with `gva scan` in a terminal instead.
- The palette's theme entry switches between the two GVA themes only.
