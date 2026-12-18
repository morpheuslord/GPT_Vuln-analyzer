# api: API bug hunting

`gva scan api` triages REST and GraphQL APIs for bugs that have no CVE: broken object-level
authorisation, missing authentication, existence leaks, data exposure, mass assignment, lifecycle
mistakes and old API versions that skipped a fix. It is triage, not exploitation.

## How it works

1. **Spec lint.** Static rules on the OpenAPI or Swagger file (and GraphQL introspection).
2. **Probe planning.** From the spec, a dependency graph (who creates what, which resource lives under which)
   and the identities you give it, the planner builds replay requests.
3. **Replay.** One class, the replay executor, is the only code that sends HTTP. Every request is checked
   against the scope file, safety tier, method policy, credential-endpoint deny list, rate limit, request
   budget and ID-walk cap.
4. **Oracles.** Pure functions compare recorded responses: owner versus other, anonymous versus authenticated,
   HEAD versus GET, v1 versus v2, existing versus missing objects, and so on. Every authorisation finding
   carries the response pair it rests on.
5. **LLM layer (optional).** The model labels fields, judges ambiguous diffs, proposes logic hypotheses and may
   request replays through typed slots. It can flag, never clear or confirm. The tool works fully with
   `--llm-mode off`.

## Inputs

| Field | Meaning |
|---|---|
| `base_url` | Target, for example `https://api.example.com` (must be in scope) |
| `spec_path` / `spec_url` | OpenAPI 3, Swagger 2 or GraphQL introspection JSON (`spec_url` must be on the same host) |
| `graphql_path` | Enables read-only GraphQL probes, for example `/graphql` |
| `identities` | Callers you control; see below |
| `har_path` | Passive mode: analyse recorded traffic (HAR or JSON lines), send nothing |
| `allow_state_changing` | Opt in to state-changing probes (see safety) |
| `max_requests`, `max_id_walk`, `max_llm_replays` | Budgets (defaults 300, 5, 10) |
| `version_prefixes` | For version diffs, oldest first, for example `["/v1", "/v2"]` |
| `extra_deny_paths` | Path fragments that must never be requested |

On the command line (`-i KEY=VALUE`), the list inputs `identities`, `version_prefixes` and `extra_deny_paths` take a
JSON or YAML flow list; the two plain lists also take comma-separated values (`-i version_prefixes=/v1,/v2`).

### Identities

```yaml
identities:
  - {label: alice, token_env: ALICE_TOKEN, owned: true, owns: {orders: ["1", "2"], users: ["1"]}}
  - {label: bob,   token_env: BOB_TOKEN,   owned: true, owns: {orders: ["3"],      users: ["2"]}}
```

`token_env` is the name of an environment variable; the token itself is never written to a file, a fact or an
evidence pack, and is scrubbed from recorded responses. `owns` maps a resource name to object IDs that identity
owns. GraphQL Global IDs go under `owns.graphql`. An anonymous identity is added automatically. Owner-versus-other
checks need at least two user identities that own different objects; if they are missing, the report lists
what was skipped and why.

## Rules

| Rule | What it means | OWASP API 2023 | CWE |
|---|---|---|---|
| `GVA-API-LINT-001..010` | Spec problems: no security scheme, unauthenticated operation, sequential IDs, open request schema, readOnly fields in writable schemas, sensitive response fields, missing 401/403, unlimited lists, plain http, unbounded input | API1-API10 | various |
| `GVA-API-AUTH-001` | Secured operation answers anonymous callers | API2 | 306 |
| `GVA-API-AUTH-002` | HEAD passes where GET is denied, or the server advertises verbs the spec lacks | API5, API9 | 285, 16 |
| `GVA-API-BOLA-001` | Another identity reads the owner's object; field-level diff attached | API1 | 639 |
| `GVA-API-LEAK-001` | Different answer for existing and missing objects (403 versus 404) | API1 | 203 |
| `GVA-API-LEAK-002` | Stack trace, SQL error or version banner in a response | API8 | 209 |
| `GVA-API-DATA-001` | Response carries undeclared or sensitive-named fields (paths only, never values) | API3 | 213 |
| `GVA-API-MASS-001` | A readOnly field written through PATCH/PUT stuck (state-changing) | API3 | 915 |
| `GVA-API-LIFE-001` | Deleted object still readable (state-changing) | API1 | 672 |
| `GVA-API-LIFE-002` | Child object resolves under the wrong parent | API1 | 639 |
| `GVA-API-VER-001` | Old version open where the new one is closed, or exposing extra fields | API9 | 285, 213 |
| `GVA-API-GQL-001` / `GQL-002` | `node(id:)` Global-ID swap; introspection exposed | API1, API8 | 639, 200 |
| `GVA-API-TRAF-001` | Traffic suggests cross-identity access (passive mode, confidence 0.35) | API1 | 639 |

## Safety model

- Safe methods only (GET, HEAD, OPTIONS, read-only GraphQL queries) by default. A GraphQL document with a
  top-level `mutation` or `subscription` is refused, whether it is sent as a POST body or as a `query` parameter.
  GraphQL documents only ever go to the configured `graphql_path`. TRACE, CONNECT and unknown verbs are never sent.
- State-changing probes (mass assignment, lifecycle) need all of: `allow_state_changing`, the
  `--allow-intrusive` flag, `allow_intrusive: true`, `allow_state_changing_api: true` and `non_production: true`
  in the scope file, and an identity marked `owned: true`. Missing any one refuses the run before a request is sent.
  Lifecycle probes only delete objects they created themselves.
- Login, token, OAuth, password-reset, MFA and similar endpoints are never requested, even when the scope would
  allow them. No time-based SQL injection and no injection payloads are sent.
- Redirects are never followed; the report notes where each one pointed and whether that place is in scope. A host
  that resolves outside the scope is refused after resolution.
- Credentials are read from the identity's environment variable at send time and held as a secret. Every spelling of
  a token a server echoes back (raw, JSON-escaped, URL-quoted, base64) is scrubbed from recorded bodies and headers.
- Specs are hostile input: size, node count, nesting and `$ref` expansion are capped, and only local `#/` references
  are followed; remote `$ref` URLs are never fetched. In passive mode, bodies of login, token and similar answers
  are dropped and each request's own credential is scrubbed from its response.
- The scope's `limits.requests_per_second` is the rate limit; `max_requests` and `max_id_walk` cap volume.
- The LLM has no HTTP tool. `request_replay` takes an operation id, two identity labels and an object label
  (`obj-N`); the executor applies every rule above, and only the owner-versus-other oracle decides whether a
  replay confirms anything.

## Limits you should know about

The tier policy is an engineering policy, not an evidence-backed protocol. The research found no tested
production-safe protocol for API authorisation testing. In one bug-bounty study 41.7% of confirmed BOLA cases
were state-changing actions, which a read-only checker cannot see; this tool's default tier will miss those.
Traffic-learned ownership (passive mode) had a 33.65% false-positive rate on synthetic data, so `TRAF-001`
hits are candidates to confirm with a controlled replay. LLM logic hypotheses came in around 66% accuracy, so
they are always shown as hypotheses. gRPC is not supported.

The host is resolved and checked against the scope before each request, but the HTTP client resolves it again when
it connects. A DNS answer that changes between the two lookups (DNS rebinding) is not caught; scope a fixed address
range with `cidrs` when that matters.

## Examples

```bash
# Spec lint only: no identities, nothing is sent
gva scan api --target https://api.example.com -i spec_path=openapi.yaml

# Owner-versus-other checks against a staging API (identities as a JSON or YAML flow list)
ALICE_TOKEN=... BOB_TOKEN=... gva scan api --scope scope.yaml --target https://staging.example.com \
  -i spec_path=openapi.yaml \
  -i 'identities=[{label: alice, token_env: ALICE_TOKEN, owned: true, owns: {users: ["1"]}},
                  {label: bob, token_env: BOB_TOKEN, owned: true, owns: {users: ["2"]}}]'

# Passive review of a recorded HAR
gva scan api --target https://api.example.com -i har_path=session.har
```
