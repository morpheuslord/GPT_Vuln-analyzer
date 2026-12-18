# End-to-end tests

`tests/e2e/` drives the real `gva` command the way a person does: `python -m gva ...` in a child
process, models off, a throwaway data directory, and local targets only. It is the check that the
pieces still fit together after a change: the CLI, the scope guard, each tool against a live
target, reports, the workflow engine, ingest, the intel store and the REST API.

## Run it

```bash
uv sync --all-extras --group dev
uv run pytest -m e2e tests/e2e        # only the end-to-end tests, about two minutes
uv run pytest -m "not e2e"            # everything else
```

The tests also run as part of a plain `uv run pytest`. Each one skips, with the reason, when
something it needs is missing, so a machine without nmap or tcpdump still passes:

| Needs | Used by | Without it |
|-------|---------|------------|
| `nmap` on `PATH` | the nmap scan against 127.0.0.1 | skipped |
| `tcpdump` with capture rights | the live loopback capture | skipped (the scapy-written capture still runs) |
| the `pcap` extra (scapy) | pcap tool and the `pcap-batch` workflow | skipped |
| the `web` extra (fastapi, uvicorn) | `gva serve` tests | skipped |

## What it runs

Nothing leaves the machine. Every target binds to `127.0.0.1`, the nmap scan uses a scope file
that allows `127.0.0.1/32` only, DNS checks use a name under `.invalid`, which never resolves,
and certificate-transparency lookups are switched off.

- **Targets** (`tests/e2e/targets.py`): a small HTTP app with deliberate weak spots (reflected
  CORS with credentials, missing security headers, a session cookie without flags, an old server
  banner) and the same app over TLS with a self-signed certificate made at test time.
- **Data** (`tests/e2e/datagen.py`): written at runtime into pytest's temporary folder, never
  committed. An auth log with a password-guessing burst, an sshd config, weak password hashes,
  an unsigned JWT, an OpenAPI spec, a capture with cleartext Basic auth (scapy), and cloud logs:
  AWS CloudTrail, VPC flow, ALB and S3 access; Azure activity and NSG flow; GCP audit and VPC
  flow. Every account, key and address in them is made up.
- **Tools** (`test_tools.py`): every tool through `gva scan` (nmap, dns, tls, http, subdomains,
  geo, api, hashes, jwt, logs, pcap, config, score, correlate), plus `gva tools`, `gva scope
  check`, `gva report` and `gva findings` and all four report formats.
- **Workflows** (`test_workflows.py`): each file in `integrations/workflows/` is planned as
  shipped with `--dry-run`, then run locally with inputs that point at the local targets and data.
- **Ingest and intel** (`test_ingest_intel.py`): `gva ingest` on the generated cloud logs with and
  without `--dry-run`, `--since` and `--max-objects`, `--print-policy`, and `gva intel update`
  from a loopback HTTPS mirror of the KEV fixture, followed by `gva scan score`.
- **API** (`test_serve.py`): starts `gva serve` on a free loopback port, posts scans, reads the
  `GET /runs/{id}/events` server-sent events until `run_finished`, and fetches status and findings.

Every command is checked the same way: the exit code, no traceback, progress lines only on
stderr (stdout carries the findings table, the run line and report paths), and a JSON report
with the documented shape. Tests that feed secrets check that the report does not repeat them.

## Adding a test

Use the `gva` fixture (`Gva` in `tests/e2e/conftest.py`): `gva("scan", "http", "--target", url,
...)` returns a `Result`; call `.assert_clean()` with the exit codes you expect, then
`.report(out_dir, ".json")` for the report path. Write any input file with a helper in
`datagen.py` at test time, use only loopback targets, and call `require_binary` or
`require_module` for anything optional.
