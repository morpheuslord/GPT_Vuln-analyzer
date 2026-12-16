# REST API

`gva serve` starts a FastAPI server on `127.0.0.1:8000`. It needs the web extra: `pip install 'gpt-vuln-analyzer[web]'`.

```
gva serve [--host 127.0.0.1] [--port 8000] [--cors-origin URL]... [--print-openapi FILE]
```

## Authentication

- Loopback binds may run without a token.
- Any other bind (`0.0.0.0`, a LAN address, a hostname) is refused at startup unless `GVA_API_TOKEN` is set.
- When a token is set, every endpoint except `GET /health` needs `Authorization: Bearer <token>`. The token is compared in constant time and is never read from the query string.
- `GET /health` without a token only returns `status`, `version` and `auth_required`.
- `mfa_token` in a scan or workflow request is a secret field: it is never logged, stored or echoed.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness and (when authorised) provider and tool status |
| GET | `/tools` | Tools, tiers, availability and input JSON schema |
| POST | `/scans` | Start a tool run (202, `RunAccepted`) |
| POST | `/workflows/runs` | Start a workflow run from YAML text or a file under the server's working directory |
| GET | `/runs` | List runs, newest first (`state`, `kind`, `offset`, `limit`) |
| GET | `/runs/{id}` | Run status |
| GET | `/runs/{id}/events` | Server-sent events, one `RunEvent` JSON per frame |
| GET | `/runs/{id}/findings` | Findings, paged and filtered |
| GET | `/findings` | Findings by `name` (latest run) or `run_id` |
| GET | `/openapi.json` | The OpenAPI schema (a copy is kept in `docs/interfaces/openapi.json`) |

Errors always look like `{"code": "...", "detail": "..."}`. Codes: `config_error` 400, `unauthorized` 401, `scope_violation` 403, `not_found` 404, `run_not_finished` 409, `payload_too_large` 413, `validation_error` 422, `too_many_runs` 429, `prompt_required` 428, `internal_error` 500, `tool_unavailable` 503.

## Findings paging and diff

`limit` (1 to 500, default 100) and `offset` page the results; `next_offset` is null on the last page. Filters: `state`, `min_severity`, `include_hypotheses`. `diff=new|unchanged|resolved` compares the run with the previous run of the same name. Findings are sorted by severity, then fingerprint. A run that has not finished returns 409.

## Progress events

```
curl -N -H "Authorization: Bearer $GVA_API_TOKEN" http://127.0.0.1:8000/runs/$RUN/events
```

Each frame has `id` (sequence from 1), `event` (the `RunEvent.kind`) and `data` (the event as one line of JSON). Late clients get the history first; send `Last-Event-ID` to resume. The stream ends after `run_finished`. A `: ping` comment is sent every 15 seconds.

## Limits and safety

- Request bodies are capped at 1 MiB; at most 4 runs execute at once; the event buffer keeps the latest 2000 events per run (a `: gap` comment tells readers how many were dropped).
- Run history lives in memory (the last 500 runs); findings are recorded in the findings database like CLI runs.
- Scope rules and safety tiers are enforced by the same `ScopeGuard` the CLI uses. Intrusive scans need `allow_intrusive` in the request and in the scope.
- The built web UI is served from `gva/interfaces/web/static` when it exists.
