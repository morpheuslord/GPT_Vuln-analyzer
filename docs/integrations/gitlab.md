# GitLab CI template

`integrations/gitlab/gva.gitlab-ci.yml` defines a hidden `.gva-base` job and a ready `gva` job on the `test` stage.

```yaml
include:
  - remote: https://raw.githubusercontent.com/morpheuslord/GPT_Vuln-analyzer/main/integrations/gitlab/gva.gitlab-ci.yml

variables:
  GVA_WORKFLOW: ci/gva-workflow.yaml
  GVA_SCOPE: ci/scope.yaml
  GVA_LLM_MODE: blind-reveal
  GVA_PROVIDERS: openai
  GVA_FAIL_ON: high
```

| Variable | Default | Meaning |
|---|---|---|
| `GVA_WORKFLOW` | required | Workflow YAML in the repository |
| `GVA_SCOPE` | none | Scope file |
| `GVA_PROVIDERS` | none | Comma-separated providers |
| `GVA_LLM_MODE` | `off` | `blind-reveal`, `seeded`, `off` |
| `GVA_FAIL_ON` | `high` | Severity gate for new findings |
| `GVA_ALLOW_FINDINGS` | `false` | `true` keeps the job green on exit code 1 |
| `GVA_IMAGE_TAG` | `3.0.0` | Image tag |
| `GVA_PROGRESS__MODE` | `auto` | Live progress in the job log: `auto`, `bar`, `plain` or `off`; `auto` prints plain lines there |
| `GVA_PROGRESS__VERBOSE` | `false` | `true` shows every host, feed or object and each finding as found |

Pin the include to a release tag or commit instead of `main` (replace `main` in the URL), and keep `GVA_IMAGE_TAG` on a fixed version, so a later change upstream cannot alter your pipeline. Any `GVA_*` setting (for example `GVA_OPENAI__MODEL`) set as a CI/CD variable reaches GVA directly.

State (`GVA_STATE_DIR`, default `.gva/`) is cached per branch with a fallback to the default branch, even when the job fails, so only new findings are reported. SARIF, JSON and Markdown reports are kept as job artifacts for 30 days (`when: always`). Put provider keys in masked, protected CI/CD variables.
