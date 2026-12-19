# n8n-nodes-gva

n8n community node for [GVA](https://github.com/morpheuslord/GPT_Vuln-analyzer): run triage tools and workflows, wait for them, and pull findings into n8n. It talks only to the GVA REST API (`gva serve`).

## Install

In n8n: Settings, Community Nodes, Install, `n8n-nodes-gva`.

Start GVA somewhere n8n can reach it, with a token for any non-loopback bind:

```bash
GVA_API_TOKEN=change-me gva serve --host 0.0.0.0
```

## Credential

Create a "GVA API" credential with the server's base URL and the API token. The credential test calls `GET /tools`, which needs the token.

## Operations

| Resource | Operation | API call | Notes |
| --- | --- | --- | --- |
| Run | Run Tool | `POST /scans` | tool, target, inputs JSON, LLM mode, providers, allow intrusive |
| Run | Run Workflow | `POST /workflows/runs` | server file path or YAML text |
| Run | Get Run | `GET /runs/{id}` | optionally waits for the run to finish |
| Finding | List Findings | `GET /runs/{id}/findings` | filters: minimum severity, diff (new, unchanged, resolved), state; Return All follows pages |

Run Tool and Run Workflow poll `GET /runs/{id}` every 3 seconds when "Wait for Completion" is on (the default). The node fails if the run ends in `failed` (the message includes the GVA exit code) or if the timeout (default 1800 s) passes first. Turn waiting off to get the run reference immediately and use Get Run later.

The node reads run status, not the live event stream, so it shows no per-host or per-feed progress while it waits. To watch a run live, turn waiting off: the run reference it returns holds `events_url` (`GET /runs/{id}/events`), a server-sent event stream of the run's `stage`, `progress`, `warning`, `provider_done` and `finding` events that any SSE client, or the GVA web UI, can follow. See `docs/concepts/progress.md`.

Scope is enforced by the GVA server. A workflow without a scope runs passive tools only, and a scope violation comes back as a node error.

## Example workflows

Import from `workflows/` (n8n: Workflows, Import from File):

- `cloudtrail-triage-s3.json`: daily S3 CloudTrail triage, then Slack notification (placeholder, disabled).
- `attack-surface-diff.json`: weekly attack-surface diff, then Slack and email placeholders (disabled).

Both run `integrations/workflows/cloudtrail-daily-triage.yaml` and `integrations/workflows/external-attack-surface.yaml`. These paths are resolved on the GVA server (relative to its working directory), not in n8n, so the files must exist there; change the path in the node if yours live elsewhere. Set your GVA credential on the GVA nodes and enable the notify node you want.

## Development

```bash
npm install
npm test
npm run build
npm run lint:workflows
```

Tests use vitest and nock (no real network).

## Publishing (owner only)

These steps need the owner's npm account and are not run by CI.

1. `cd integrations/n8n`
2. Set the version in `package.json` (for example `2.0.0`), then `npm install` to refresh the lockfile.
3. `npm test && npm run build` and check `npm pack --dry-run` lists only `dist`, `workflows` and this README.
4. `npm login`
5. `npm publish --access public` (add `--provenance` when publishing from CI with trusted publishing).
6. Optional: submit the package for n8n community node verification (it must keep `n8n-community-node-package` in keywords and have no runtime dependencies, which this package satisfies).
