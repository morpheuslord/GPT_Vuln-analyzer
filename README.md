<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/gva-logo-dark.svg">
    <img src="docs/assets/logo/gva-logo-light.svg" alt="GVA" height="72">
  </picture>
</p>

# GVA: hybrid deterministic and LLM security triage

[![CI](https://github.com/morpheuslord/GPT_Vuln-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/morpheuslord/GPT_Vuln-analyzer/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/morpheuslord/GPT_Vuln-analyzer/badge)](https://scorecard.dev/viewer/?uri=github.com/morpheuslord/GPT_Vuln-analyzer)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18378/badge)](https://www.bestpractices.dev/projects/18378)
[![CodeQL](https://github.com/morpheuslord/GPT_Vuln-analyzer/actions/workflows/codeql.yml/badge.svg)](https://github.com/morpheuslord/GPT_Vuln-analyzer/actions/workflows/codeql.yml)
[![PyPI](https://img.shields.io/pypi/v/gpt-vuln-analyzer)](https://pypi.org/project/gpt-vuln-analyzer/)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
[![Docs](https://img.shields.io/badge/docs-mkdocs-informational)](https://morpheuslord.github.io/GPT_Vuln-analyzer/)

GVA (GPT Vuln-analyzer) is a security **triage and bug-hunting toolkit**. Every tool produces two analyses
side by side: a deterministic one (parsed facts, rule-based findings, computed severity) and an LLM one that
starts from the same facts, forms its own view, and then has to reconcile with the code's verdicts, claim by
claim. It finds, verifies, scores and explains problems. **It never exploits them.**

It is built to run unattended in CI, on a schedule and in multi-step recon workflows, and it is just as
usable interactively from a terminal UI or a web UI. It is also useful for findings that have no CVE:
misconfigurations, API authorisation flaws, suspicious log activity.

**Documentation: <https://morpheuslord.github.io/GPT_Vuln-analyzer/>**

## Why it is built this way

- **Code owns the facts.** Identifiers, counts, scores, hosts and pass/fail rules come from code and local intel
  snapshots, never from a model.
- **The model flags, it never clears.** It can add a claim (with evidence), dispute one (citing a fact) or
  refine one. Only a deterministic check confirms or closes a finding. A real disagreement becomes a
  `CONFLICT` for a human, not a silent downgrade.
- **Blind first.** The model sees the facts, commits to its claims, and only then sees the deterministic
  verdicts. This avoids the rubber-stamping that seeded models show.
- **Attacker text is hostile.** Banners, DNS records, headers and log lines are quarantined and normalised
  before a model sees them, and the model gets no shell, network or scan-launching tool.
- **No model required.** `--llm-mode off` is fully functional for every tool.

## Tools

| Tool | What it triages |
|---|---|
| `nmap` | Service scans, version-to-CVE candidates with KEV and EPSS |
| `dns`, `subdomains` | Records, SPF, DMARC, DKIM, DNSSEC, zone transfers, takeover fingerprints |
| `tls`, `http`, `jwt` | Protocols and chains, headers, cookies, CSP and CORS, RFC 8725 token checks |
| `geo` | IP geolocation and ASN from at least two sources |
| `pcap`, `logs` | Capture and log triage, ARP spoofing, cleartext credentials, Sigma-style detections |
| `config`, `hashes` | Firewall and sshd configuration audits, password and hash weakness |
| `api` | OpenAPI lint, broken object-level authorisation and mass-assignment checks |
| `score`, `correlate` | CVSS, SSVC, KEV and EPSS prioritisation; cross-tool finding links |
| `ingest` | Read-only triage of S3, GCS, Azure Blob and local logs, mapped to OCSF |

## Install

```bash
pip install "gpt-vuln-analyzer[all]"      # Python 3.11+
gva --version
```

Or use the container, which includes nmap and testssl.sh:

```bash
docker run --rm ghcr.io/morpheuslord/gva --version
```

The PyPI name `gva` belongs to another project; this one is published as **`gpt-vuln-analyzer`**.

## Quick start

```bash
gva tools                                   # what is available and what each tool touches
gva intel update                            # local CVE, KEV, EPSS and CWE snapshots (once)
gva scan dns --target example.com           # one explicit target is an implicit scope
gva scan tls --target example.com -o markdown
gva run integrations/workflows/external-attack-surface.yaml -i domain=example.com --scope scope.yaml --fail-on high
```

Add a model whenever you want the second opinion:

```bash
export ANTHROPIC_API_KEY=...                # or OPENAI_API_KEY, GEMINI_API_KEY; Ollama needs no key
gva scan http --target https://example.com --llm-mode blind-reveal
```

Copy [`.env.example`](.env.example) to `.env` for every setting. The 2.x variable names still work.

## Detection rules

`gva ingest` runs declarative detection rules over the events it reads. Rules are data, never code: nothing
downloaded is executed.

- **Formats:** Sigma, GVA JSON and YAML, Wazuh XML, Elastic TOML and ModSecurity (OWASP CRS).
- **Sources:** the bundled GVA pack (MIT), upstream rule sets fetched on your machine (SigmaHQ, OWASP CRS, and
  opt-in Elastic and Wazuh), and your own folders. Upstream rules are pinned to a commit, fetched over HTTPS
  from GitHub only, and extracted safely. Every fetch step is written to the rules log.
- **Credit:** hits from upstream rules show their author, source and licence in every report format. See the
  [rule credits](https://morpheuslord.github.io/GPT_Vuln-analyzer/ingest/rule-credits/).

```bash
gva rules update            # fetch the pinned upstream rule sets (asks nothing, logs everything)
gva rules list              # what is installed, enabled and able to run
gva ingest ./logs           # run the rules; first run offers the SigmaHQ and CRS download once
```

Rules are never fetched by surprise: `gva ingest` only offers the download once, on a terminal, and CI never
gets prompted.

## Safety

GVA is a triage tool, not a penetration-testing or exploitation framework: it ships no exploits, payloads or
attack modules, and cloud ingest is read-only. Use it on systems you are authorised to assess. Every contact
with a target passes a scope guard, and tools are grouped into three tiers: `passive`, `safe_active` and
`intrusive`. Intrusive runs (root scans, NSE `vuln` scripts, state-changing API tests) need both
`--allow-intrusive` and `allow_intrusive: true` in the scope file.
In the container, root-only nmap profiles also need an explicit opt-in for that run:
`--user root --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN`
([details](https://morpheuslord.github.io/GPT_Vuln-analyzer/quickstart/docker/)).

## Interfaces and integrations

- **CLI**: `gva scan`, `gva run`, `gva ingest`, `gva intel`, `gva findings`, `gva scope`
- **REST API and web UI**: `gva serve` (loopback by default; any other bind needs `GVA_API_TOKEN`), `gva gui`
- **Terminal UI**: `gva tui`
- **CI**: a GitHub Action with SARIF upload, and a GitLab CI template
- **n8n**: a community node for running tools and workflows

## Development

```bash
uv sync --all-extras --group dev
uv run pytest
uv run ruff check . && uv run mypy
uv run mkdocs serve
```

See the [contributing guide](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md). What the repository does for supply-chain
security is in the [OpenSSF practices page](https://morpheuslord.github.io/GPT_Vuln-analyzer/development/openssf/).

## Upgrading from 2.x

3.0 is a rewrite. The old `gpt_vuln.py` entry point, the desktop GUI, `install.sh`, `requirements.txt` and the
`package/` copy are gone. Everything is now the `gva` command. Your provider keys keep working under their old
names. See the [changelog](CHANGELOG.md).

## Licence

MIT. The container image also ships nmap (NPSL) and testssl.sh (GPL-2.0) as separate programs, and the optional
`pcap` extra uses Scapy (GPL-2.0); see `THIRD_PARTY_NOTICES`.
