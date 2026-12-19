# GitHub Action

The root `action.yml` runs a GVA workflow from the `ghcr.io/morpheuslord/gva` image and reports what is new since the last run.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `workflow` | required | Workflow YAML, relative to the repository root |
| `scope` | none | Scope file; without one only passive tools run |
| `providers` | configured defaults | Comma-separated LLM providers (`openai`, `claude`, `gemini`, `ollama`), or `all` |
| `llm-mode` | `off` | `blind-reveal`, `seeded` or `off` |
| `fail-on` | `high` | Fail on new findings at or above this severity |
| `state-dir` | `.gva` | Findings database location (cache it) |
| `report-dir` | `gva-report` | Where reports are written |
| `image-tag` | `2.0.0` | Image tag to run, or a `sha256:` digest to pin the exact image |
| `progress` | `auto` | Live progress in the job log: `auto`, `bar`, `plain` or `off`. `auto` prints plain lines, since a job log is not a terminal |
| `verbose` | `false` | `true` shows every host, feed or object, each finding as found, and GVA's info logs |

## Outputs

`sarif-path`, `json-path`, `markdown-path`, `new-findings` (count of findings new since the last run) and `exit-code` (0 clean, 1 new findings at or above `fail-on`, 2 usage or scope error, 3 runtime failure).

## Example

State is kept with `actions/cache`, so repeated runs report only new findings. The SARIF upload uses `if: always()` so findings still reach code scanning when the gate fails the job.

```yaml
name: gva
on:
  schedule: [{ cron: "0 6 * * *" }]
  workflow_dispatch:

jobs:
  triage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Restore GVA state
        uses: actions/cache@v4
        with:
          path: .gva
          key: gva-state-${{ github.ref_name }}-${{ github.run_id }}
          restore-keys: gva-state-${{ github.ref_name }}-

      - name: Run GVA
        id: gva
        uses: morpheuslord/GPT_Vuln-analyzer@v2
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        with:
          workflow: ci/gva-workflow.yaml
          scope: ci/scope.yaml
          llm-mode: blind-reveal
          providers: openai
          fail-on: high

      - name: Upload SARIF
        if: always() && steps.gva.outputs.sarif-path != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.gva.outputs.sarif-path }}

      - name: Keep reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: gva-report
          path: gva-report/
```

## Notes

- Inputs are validated (relative paths only, fixed value sets) and passed to the container as separate arguments, never through a shell string.
- Only the names of provider, geo-lookup (`GEOIP_API_KEY`, `IP2LOCATION_API_KEY`), AWS and `GVA_*` variables are forwarded to the container; Docker reads the values from the step environment, so no secret value is printed.
- The action runs the image with Docker, so it needs a Linux runner.
- Progress goes to the job log on stderr as plain lines (see [Live progress](../concepts/progress.md)). `progress` and `verbose` reach GVA as `GVA_PROGRESS__MODE` and `GVA_PROGRESS__VERBOSE`, and only when changed from their defaults, so a `GVA_PROGRESS__*` variable set on the step still applies.
- Report outputs only name files written by this run; an older report left in `report-dir` is never reported as the current one.
- Pin actions to a full commit SHA (with the version in a comment) rather than a moving tag, this action included: `uses: morpheuslord/GPT_Vuln-analyzer@<commit-sha> # v2.0.0`. The example above uses tags for readability.
- Intrusive tiers need `allow_intrusive` in the scope file and are not enabled by this action.
