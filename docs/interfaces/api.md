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
- `mfa_token` in a scan or workflow request is a secret field: it is never logged, stored or echoed. Send it as the top-level field, never inside `inputs` (that is refused). A scan passes it to the tool's `mfa_token` input, so only tools that declare one accept it.

### Running without a token

A tokenless server (loopback only) adds two defences against web pages open in the same browser:

- The `Host` header must be a loopback name (`127.0.0.1`, `localhost`, `[::1]`, or the address it was bound to). A DNS-rebinding page still sends its own hostname and gets `400 Invalid host header` (plain text, from Starlette).
- `POST` requests must say `Content-Type: application/json`; anything else gets 415 `unsupported_media_type`. Browsers cannot send that type cross-site without a CORS preflight, which the server does not grant. With `curl`, add `-H 'Content-Type: application/json'`.

With a token set, any `Host` is accepted and the content-type rule is off: nothing happens without the token.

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

Errors always look like `{"code": "...", "detail": "..."}`. Codes: `config_error` 400, `unauthorized` 401, `scope_violation` 403, `not_found` 404, `run_not_finished` 409, `payload_too_large` 413, `unsupported_media_type` 415, `validation_error` 422, `prompt_required` 428, `too_many_runs` 429, `internal_error` 500, `tool_unavailable` 503. Validation errors name the field and the problem but never repeat the value that was sent. A scan whose target or tier the scope refuses gets 403 before anything runs.

## What was analysed

Once a run has finished, `GET /runs/{id}` (and each entry of `GET /runs`) carries `coverage`: one
entry per tool report with `tool`, `subject`, `finding_count`, `fallback` (true when GVA built the
record from the report's facts because the tool gave none) and `coverage` with `summary`, `items`
(`label`, `value`), `sample`, `empty_reason` and `stored` (false for a dry run). Every text is
cleaned, secrets in sample lines are masked, and `[settings.coverage].sample_lines` caps the samples.
See [What was analysed](../concepts/coverage.md).

## Findings paging and diff

`limit` (1 to 500, default 100) and `offset` page the results; `next_offset` is null on the last page. Filters: `state`, `min_severity`, `include_hypotheses`. `diff=new|unchanged|resolved` compares the run with the previous run of the same name. Findings are sorted by severity, then fingerprint. A run that has not finished returns 409.

## Progress events

```
curl -N -H "Authorization: Bearer $GVA_API_TOKEN" http://127.0.0.1:8000/runs/$RUN/events
```

Each frame has `id` (sequence from 1), `event` (the `RunEvent.kind`: `stage`, `progress`, `warning`, `finding`, ...) and `data` (the event as one line of JSON). `progress` frames carry `task`, `current`, `total`, `unit`, `item`, `done` and `percent`; see [Live progress](../concepts/progress.md) for every field. `gva serve` names this route on stderr when it starts. Late clients get the history first; send `Last-Event-ID` to resume. The stream ends after `run_finished`, which is sent only once the run's status, findings and exit code are final, so `GET /runs/{id}` and its findings are ready the moment it arrives; its `data` holds `exit_code` and `finding_counts`. A `: ping` comment is sent every 15 seconds. A client that disconnects does not stop the run.

## Limits and safety

- Request bodies are capped at 1 MiB, chunked or not (413); at most 4 runs execute at once (429 after that); the event buffer keeps the latest 2000 events per run (a `: gap` comment tells readers how many were dropped).
- Run history lives in memory (the last 500 runs); findings are recorded in the findings database like CLI runs.
- Scope rules and safety tiers are enforced by the same `ScopeGuard` the CLI uses. Intrusive scans need `allow_intrusive` in the request and in the scope.
- The built web UI is served from `gva/interfaces/web/static` when it exists; paths that leave that directory, directly or through a symlink, are never served.
- CORS is off unless `--cors-origin` is given; it then allows only `GET` and `POST`, and `*` is refused while a token is set.
- `workflow_path` must be a `.yml`/`.yaml` file under the directory `gva serve` was started in; relative paths are taken from there.

## OpenAPI

`docs/interfaces/openapi.json` is generated, and a test checks it against the code. After changing an endpoint or a schema, regenerate it:

```
gva serve --print-openapi docs/interfaces/openapi.json
```
