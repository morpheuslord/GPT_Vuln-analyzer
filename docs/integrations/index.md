# Integrations

- [n8n node](n8n.md): drive GVA from n8n workflows.
- [GitHub Action](github-action.md): scheduled or PR triage with SARIF upload to code scanning.
- [GitLab CI template](gitlab.md): the same with cache-persisted state and report artifacts.

All three use the same engine: they run `gva run` or call the REST API and respect exit codes (0 clean, 1 new findings at or above the threshold, 2 usage or scope error, 3 runtime failure).
