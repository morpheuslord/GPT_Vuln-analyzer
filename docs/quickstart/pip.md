# Install with pip

GVA needs Python 3.11 or newer. The package is published as **`gpt-vuln-analyzer`** (the name `gva` on PyPI
belongs to another project); the command it installs is `gva`.

```bash
pip install "gpt-vuln-analyzer[all]"
gva --version
```

## Extras

The base install covers the network, DNS, TLS, HTTP, JWT, hash, scoring and workflow features. Heavier
dependencies are optional.

| Extra | Adds | Needed for |
|---|---|---|
| `pcap` | Scapy | `gva scan pcap` |
| `aws` | boto3 | `gva ingest s3://...` |
| `gcp` | google-cloud-storage, google-auth | `gva ingest gs://...` |
| `azure` | azure-storage-blob, azure-identity | `gva ingest az://...` |
| `ingest` | DuckDB, pySigma | Log triage store and Sigma detections |
| `tui` | Textual | `gva tui` |
| `web` | FastAPI, uvicorn, sse-starlette | `gva serve`, `gva gui` |
| `all` | Everything above | |

```bash
pip install "gpt-vuln-analyzer[web,tui]"
```

!!! note "Optional programs"
    `nmap` must be installed for the `nmap` tool. `testssl.sh` is used by the `tls` tool when it is on your
    `PATH`; without it GVA falls back to a built-in check and says which checks it could not perform.
    The [container image](docker.md) ships both.

## Configure a model (optional)

GVA runs without any model. To add one, set the key for any provider you want, in the environment or in a `.env` file:

```bash
export OPENAI_API_KEY=...      # or ANTHROPIC_API_KEY, GEMINI_API_KEY
export GVA_LLM_MODE=blind-reveal
```

The old 2.x names (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_MODEL`, ...) keep working.
The v3 names use a `GVA_` prefix and a double underscore for nesting, for example `GVA_OPENAI__API_KEY` and
`GVA_ANTHROPIC__MODEL`. Precedence, highest first: arguments, `GVA_*` environment, legacy environment
names, the same two kinds of names in `.env`, then `gva.toml`.

Without a configured provider the mode is `off`; with one it defaults to `blind-reveal`.

## First run

```bash
gva tools                                    # list tools, safety tiers, and whether each can run here
gva intel update                             # download CVE, KEV, EPSS, CWE snapshots (once)
gva scan dns --target example.com            # a single explicit target is an implicit one-target scope
gva scan tls --target example.com --llm-mode off -o markdown
```

For anything beyond one explicit target, write a [scope file](../concepts/scope-and-safety.md#the-scope-file)
and pass it with `--scope`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, no new findings at or above `--fail-on` |
| 1 | New findings at or above the threshold |
| 2 | Usage, configuration or scope error |
| 3 | Runtime failure |
