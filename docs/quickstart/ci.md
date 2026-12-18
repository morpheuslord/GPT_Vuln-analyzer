# Use in CI

GVA is a run-to-completion process with meaningful exit codes, so it drops into any pipeline. Scheduling is
the pipeline's job (cron, CI schedules, n8n or a Kubernetes CronJob).

## GitHub Actions

The repository ships a Docker action that runs a workflow from the GHCR image and uploads SARIF to
GitHub code scanning.

```yaml
name: attack-surface
on:
  schedule: [{ cron: "0 5 * * *" }]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  gva:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4            # keeps the findings database between runs
        with:
          path: .gva
          key: gva-state-${{ github.run_id }}
          restore-keys: gva-state-
      - uses: morpheuslord/GPT_Vuln-analyzer@v3
        with:
          workflow: .gva/external-surface.yaml
          scope: .gva/scope.yaml
          providers: claude,openai
          fail-on: high
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

Details and inputs are on the [GitHub Action page](../integrations/github-action.md).

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/morpheuslord/GPT_Vuln-analyzer/main/integrations/gitlab/gva.gitlab-ci.yml
```

See [GitLab CI](../integrations/gitlab.md) for the variables the template reads.

## Any other CI

```bash
pip install "gpt-vuln-analyzer[all]"        # or: docker run ghcr.io/morpheuslord/gva ...
gva run .gva/external-surface.yaml --scope .gva/scope.yaml --fail-on high -o sarif --out-dir gva-report
```

Progress goes to stderr. A CI log is not a terminal, so GVA prints plain progress lines there by default;
`--progress plain|off` or `GVA_PROGRESS__MODE` choose explicitly and `-v` adds detail. See
[Live progress](../concepts/progress.md).

## What fails the build

- Exit code `1` means new findings at or above `--fail-on` (`info < low < medium < high < critical`).
- Only findings in the states `AGREE`, `DET_ONLY`, `DET_DISPUTED` and `LLM_ONLY_SUPPORTED` count.
- `CONFLICT` items are listed for review but do not fail the build unless you pass `--fail-on-conflict`.
- `LLM_ONLY_UNVERIFIED` hypotheses never gate and never enter the new/resolved diff.
- Exit code `2` is a configuration or scope error, `3` a runtime failure.

Fingerprints come from the deterministic subject and rule only, so a model that words something
differently does not create churn between runs.

## Keep state between runs

The new/unchanged/resolved diff needs the findings database from the previous run. Persist the `.gva/`
folder with your CI's cache or as an artifact. A remote state backend is not part of 3.0.
