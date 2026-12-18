# n8n node

`n8n-nodes-gva` adds a GVA node to n8n with the operations Run Tool, Run Workflow, Get Run and List Findings, backed by the REST API and a credential holding the base URL and API token. The node waits by polling run status, so it shows no live progress; with "Wait for Completion" off it returns the run's `events_url`, the [live progress](../concepts/progress.md) stream. See `integrations/n8n/README.md` for installation, polling behaviour, the two importable example workflows and the owner-only npm publish steps.
