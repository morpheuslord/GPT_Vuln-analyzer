# What was analysed

Every tool, workflow step and ingest run now says what it actually read: how many objects, files,
hosts, ports, records or requests, how large, in which formats, over which time range, and a few
short sample lines. A result with no findings then reads as "no findings in *this data*" instead of
an empty table, and a dry run says plainly that it stored nothing.

```console
$ gva ingest s3://flow-logs/ --profile audit --since 24h --max-objects 50 --dry-run
No findings in ingest on s3://flow-logs/: Read 50 S3 objects (12.3 MB): 48,210 VPC flow records
  objects read: 50 of 312
  bytes read: 12.3 MB
  formats: aws_vpc_flow (50)
  time range: 2026-12-17 08:00 to 2026-12-18 08:00 UTC
  sample:
    2 123456789010 eni-0a1 10.0.1.5 10.0.2.9 443 49152 6 10 840 ACCEPT OK
  Dry run: nothing was stored
run 7f3a91c2d4e54b0f9a1c6e2b3d8f0a11: 0 findings, 0 new
```

When a run has findings, the findings table comes first and each report follows as
`What was analysed (<tool> on <subject>): <summary>` with the same lines under it.

## Where it shows

| Interface | What you get |
|---|---|
| `gva scan`, `gva run`, `gva ingest` | The block above on stdout, after the findings and before the `run ...` line. |
| Reports | A "What was analysed" section in Markdown and HTML, a `coverage` list in JSON, and `runs[0].properties.coverage` in SARIF. |
| REST API | `GET /runs/{id}` and `GET /runs` carry `coverage`: one entry per report with `tool`, `subject`, `finding_count`, `fallback` and `coverage` (`summary`, `items`, `sample`, `empty_reason`, `stored`). |
| Web UI | A "What was analysed" panel on a finished run, with the counts as a list, sample lines in a monospace block and a "Dry run: nothing was stored" badge. An empty ledger names what was analysed. |
| Terminal UI | The result under the Progress view (`2`) lists each report once the run ends. |

## When a tool says nothing

A tool that has not filled in its own record still gets one, built from its report: the number of
facts by kind, rule findings, warnings and checks it skipped. Such a record has `fallback: true`
in JSON and the API. A report with no facts at all says why, from its first warning or "the tool
reported no facts".

## Sample lines are untrusted

Sample lines come from the data that was analysed, which a target or a log writer controls. Before
they are shown anywhere, secrets are masked (access keys, tokens, passwords, bearer headers, private
keys) and the text is cleaned like every other target string: no escape sequences, invisible or
bidi characters, one line each, at most 300 characters and five lines. HTML and the web UI escape
them, Markdown escapes its own syntax, and the terminal prints them literally. They are never put
into an evidence pack or sent to a model.

## Settings

Set the defaults in the `[settings.coverage]` table of the config file, or as `GVA_COVERAGE__<NAME>`:

```toml
[settings.coverage]
show = true          # print the block after scan, run and ingest
sample_lines = 3     # 0 to 5 sample lines; 0 shows none unless -v
in_reports = true    # add the section to Markdown, HTML, JSON and SARIF reports
```

| Setting | Environment variable | Default | What it does |
|---|---|---|---|
| `show` | `GVA_COVERAGE__SHOW` | `true` | Print "What was analysed" after `gva scan`, `gva run` and `gva ingest`, and in the terminal UI. |
| `sample_lines` | `GVA_COVERAGE__SAMPLE_LINES` | `3` | How many masked sample lines to show (0 to 5), in the terminal, the terminal UI and the API. |
| `in_reports` | `GVA_COVERAGE__IN_REPORTS` | `true` | Add the section to every report format. Reports keep all sample lines a tool gave (at most five). |

Command-line flags win for one run:

- `--coverage` / `--no-coverage` turn the block on or off. With it off, a run with no findings
  still prints `No findings.`.
- `-v` shows every sample line, up to five, whatever `sample_lines` says.
- `--quiet` hides the block along with everything else but errors.

## For tool authors

A tool fills `DeterministicReport.coverage` in `analyse()` with a `Coverage` record from
`gva.core.evidence`: a one-sentence `summary`, `items` as plain counts in words (for example
`("objects read", "50 of 312")`), up to five short `sample` lines with secrets already masked,
`empty_reason` when nothing could be read, and `stored=False` for a dry run. `gva.report.coverage`
holds the shared wording that every interface uses.
