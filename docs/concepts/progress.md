# Live progress

Every long-running path in GVA reports what it is doing while it does it: which pipeline stage is
running, which host, feed or object a tool is working on, how many of how many are done, how many
bytes a download has fetched, and which LLM stage is running for which provider. The same events reach every
interface, so the command line, the REST API, the terminal UI, the web UI and CI logs all show the
same progress.

## Where progress comes from

A run publishes `RunEvent`s on its event bus. Two kinds carry progress:

`stage`
:   A named step started: `tls: collecting`, `resolving example.com`, `downloading nvd`. The
    `message` names the step. `data["stage"]` holds a pipeline letter (`D`, `Q`, `B`, `R`, `V`, `A`,
    `O`, see [the hybrid pipeline](hybrid-pipeline.md)) only when the step is one of the pipeline's
    stages; a tool's own phases have no letter.

`progress`
:   A count moved on a task. `data` always has the same fields:

    | Field | Meaning |
    |---|---|
    | `task` | The task's name, for example `hosts`, `sources`, `nvd download`. |
    | `current` | How many are done so far. |
    | `total` | How many there are, or `null` while that is not known yet. |
    | `unit` | What is counted: `hosts`, `sources`, `bytes`, ... (may be empty). |
    | `item` | What is being worked on now (a host, a feed, an object key), or `null`. At most 200 characters. |
    | `done` | `true` on the task's last event. |
    | `percent` | `current / total` as a percentage, or `null` when `total` is unknown. |

Alongside them, `warning` (something failed but the run carries on), `error`, `provider_done` (one
LLM provider finished, with `data["ok"]`), `finding` and the `run_started` / `step_started` /
`run_finished` events frame the run. `step_id` is set on events from a workflow step and `provider`
on per-provider LLM events.

Progress events are throttled per task: a task sends at most one event every
`event_interval` seconds (0.2 by default), so a loop over thousands of items cannot flood a stream.
The first event of a task, its final event and the event that reaches the total always go out.

Messages and items are shown to people, so GVA only ever puts host names, feed names, object keys
and counts in them, never keys, tokens, passwords or MFA codes. Every interface strips control and
escape characters from them before drawing anything, so nothing a target sends back can style or
move a terminal.

## On the command line

`gva scan`, `gva run`, `gva ingest` and `gva intel update` show live progress on **stderr**. Reports,
tables and JSON written to stdout stay clean, so `gva scan ... -o json > out.json` and pipes work
unchanged.

| Option | What it does |
|---|---|
| `--progress auto` | The default. Live bars when stderr is a terminal, plain lines otherwise (CI logs, pipes, files). |
| `--progress bar` | Live spinners and bars for every task that reports counts, with stage lines, warnings and provider results printed above them. The bars disappear when the command ends; the lines stay. |
| `--progress plain` | One line per stage and, per task, a line at most every `plain_interval` seconds plus its final count. No colour, no cursor movement. |
| `--progress off` | Nothing until the end. |
| `-v`, `--verbose` | Every event: each item a tool works on, each finding as it is confirmed, every provider event, and GVA's own log messages at INFO level. |
| `--quiet` | Only errors. Always turns progress off, whatever `--progress` says. |
| `--no-color` | No colour in the bars and lines. Plain mode never uses colour. |

Flags beat settings for one run: `--quiet` means off, `--progress` picks the mode, and `-v` adds
detail on top of what the settings ask for.

Plain mode looks like this (the bracket is the time since the command started):

```text
[    0.0s] started tls
[    0.0s] tls: collecting
[    0.4s] hosts: 0 hosts of 3 hosts (0%)
[    2.4s] hosts: 2 hosts of 3 hosts (67%) b.example.com
[    3.1s] hosts: done, 3 hosts
[    3.1s] tls: analysing what was collected
[    9.8s] finished tls in 9.8s
```

## Settings

Set the defaults in the `[settings.progress]` table of the config file, or as `GVA_PROGRESS__<NAME>`
environment variables:

```toml
[settings.progress]
mode = "auto"
verbose = false
plain_interval = 2.0
event_interval = 0.2
show_findings = false
timestamps = true
```

| Key | Environment variable | Default | Meaning |
|---|---|---|---|
| `mode` | `GVA_PROGRESS__MODE` | `auto` | `auto`, `bar`, `plain` or `off`, as for `--progress`. |
| `verbose` | `GVA_PROGRESS__VERBOSE` | `false` | As `--verbose`. |
| `plain_interval` | `GVA_PROGRESS__PLAIN_INTERVAL` | `2.0` | In plain mode, the fewest seconds between two lines about the same task. `0` prints every event. |
| `event_interval` | `GVA_PROGRESS__EVENT_INTERVAL` | `0.2` | The fewest seconds between two progress events about the same task, for every interface (CLI, API stream, TUI, web UI). Final counts always go out. |
| `show_findings` | `GVA_PROGRESS__SHOW_FINDINGS` | `false` | Print each finding the moment it is confirmed, not only in the final table. `--verbose` turns it on too. |
| `timestamps` | `GVA_PROGRESS__TIMESTAMPS` | `true` | Prefix every line with the seconds since the command started. |

## In CI

A CI log is not a terminal, so the default `auto` mode prints plain lines there: one per stage, a
count for each task every couple of seconds, and the final count of each task. Nothing in a job
log moves or redraws.

- The [GitHub Action](../integrations/github-action.md) takes `progress` (default `auto`) and
  `verbose` (default `false`) inputs.
- The [GitLab template](../integrations/gitlab.md) sets `GVA_PROGRESS__MODE` and
  `GVA_PROGRESS__VERBOSE`, which GVA reads itself.
- Anywhere else, pass `--progress plain` (or set `GVA_PROGRESS__MODE=plain`) to be sure of plain
  lines, and `--progress off` to keep the log to the final result.

## Over the REST API

`gva serve` prints, on stderr, where it listens and that runs stream their progress. Each run's
events, progress included, are a server-sent event stream at `GET /runs/{id}/events`:

```bash
curl -N -H "Authorization: Bearer $GVA_API_TOKEN" http://127.0.0.1:8000/runs/$RUN/events
```

Each frame's `event` is the `RunEvent.kind` (`stage`, `progress`, `warning`, ...) and its `data` is
the whole event as one line of JSON:

```text
id: 7
event: progress
data: {"run_id":"r-1","kind":"progress","step_id":null,"provider":null,"message":"","data":{"task":"hosts","current":2,"total":3,"unit":"hosts","item":"b.example.com","done":false,"percent":66.7},"ts":"2026-12-18T08:00:02Z"}
```

Late clients get the history first and `Last-Event-ID` resumes a stream; see
[REST API](../interfaces/api.md#progress-events) for buffering and keep-alives. The n8n node reads
run status rather than this stream; with "Wait for Completion" off it returns `events_url` for a
client that wants to follow the run live.

## In the terminal UI

The Progress view (`2`) of `gva tui` shows the stage grid (D Q B R V A O against providers), and
under it the run's current activity and a live task list: a bar with a percentage for each task
whose size is known, a spinner while it is not, byte counts shown as KB and MB, and the item being
worked on. Finished tasks fold into one summary line. The event log underneath keeps stage messages,
warnings, errors and provider results; progress updates only move the task list, and each task adds
one log line when it finishes. See [Terminal UI](../interfaces/tui.md).

## In the web UI

The web UI's run page follows the same `GET /runs/{id}/events` stream. It redraws the stage by
provider matrix as events arrive, shows a bar for each task that is counting (a sweeping bar while
the total is unknown), folds finished tasks into one line and keeps a timed activity log of the
last 200 steps, warnings, errors and provider results. The activity log and verbose detail can be
switched on or off in the UI's settings. `gva gui` prints the address it serves on stderr when it starts.
See [Web UI](../interfaces/web.md).
