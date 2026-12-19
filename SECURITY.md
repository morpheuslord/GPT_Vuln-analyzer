# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 2.x | Yes, security fixes are released as patch versions |
| 1.x | No, please upgrade to 2.x |

Only the latest 2.x release gets fixes. If you are on an older 2.x, the fix is to upgrade.

## Reporting a vulnerability

Please report privately. Do not open a public issue or pull request for a vulnerability.

Use GitHub private vulnerability reporting:
<https://github.com/morpheuslord/GPT_Vuln-analyzer/security/advisories/new>

Include the GVA version (`gva --version`), how you installed it, what you did, what you expected and what
happened. A small reproducer (a log file, a rule file, a config) helps most.

What to expect:

- **Acknowledgement within 7 days.**
- A first assessment (accepted, need more information, or not a vulnerability) shortly after.
- **A fix and coordinated disclosure within 90 days** of your report. Simple issues are usually faster. If a fix
  needs longer, we will tell you why and agree a new date with you.
- Credit in the advisory and the changelog, unless you prefer to stay anonymous.

Please give us the time above before disclosing publicly.

## Scope

In scope:

- The `gva` package, CLI, REST API, terminal UI and web UI.
- Scope guard bypasses (a tool contacting a target the scope file does not allow).
- Prompt-injection paths that make a model act on attacker text (GVA gives models no shell, network or
  scan-launching tool; a way around that is a vulnerability).
- Unsafe parsing of hostile input: logs, pcaps, rule files, archives, configs, scan output.
- Detection rules fetched at runtime and everything around fetching them (see the trust model below).
- The release pipeline, container image and published packages.

Out of scope:

- The content of upstream rules (SigmaHQ, OWASP CRS, Elastic, Wazuh). A wrong or noisy upstream rule is a bug
  for that project; report it there. A way for such a rule to do something other than match events is in scope.
- Findings GVA reports about the systems you scan. GVA is a triage tool and those are its output.
- Issues that need an attacker who already controls your machine, your GVA data directory or your API token.
- Denial of service by deliberately huge local inputs that you chose to feed in, unless a documented limit
  fails to hold.

## Trust model for downloaded rules

`gva rules update` can download detection rules from upstream repositories onto your machine. These rules are
**data, never code**:

- **Declarative only.** Loaders read Sigma, GVA JSON/YAML, Wazuh XML, Elastic TOML and ModSecurity rules into one
  rule model. Nothing from the internet is imported, evaluated or executed. Field maps are data files and
  accept only the restricted forms `raw:`, `ocsf:`, `col:` and `virtual:`; no raw SQL.
- **HTTPS only.** Every URL the rules code touches (the source index, source repositories, archives, the
  GitHub API for `--latest`, and every redirect hop) must be `https`. Anything else is refused and logged.
  Only GitHub's hosts (`github.com`, `codeload.github.com`, `api.github.com`, `raw.githubusercontent.com`) are
  contacted. GVA never downloads a separate checksum or signature file and trusts it.
- **Pinned commits.** The source list pins each upstream to a full commit SHA. The index comes from GVA's own
  repository over HTTPS, or from the copy bundled in the signed release. A remote list can only move the `ref`
  and `folders` of a source the bundled list already has; repository, licence, credit and the on or off default
  stay as shipped, and a source only the remote list offers stays off until you enable it. The archive sha256 is
  logged and stored, and a different digest for the same commit is logged as a warning.
- **Safe extraction.** Archive size, extracted size, file count and single-file size are capped. Absolute paths,
  `..`, symlinks, hardlinks and devices are refused. Only mapped folders are kept. A failed update keeps the
  previous install.
- **Hardened compilation.** Rules compile to read-only DuckDB queries through a restricted grammar, with a
  per-rule timeout.
- **Nothing is fetched on its own.** `gva ingest` downloads rules only after you answer "y" to the first-run
  prompt on a terminal (never in CI), or when you run `gva rules update`. Elastic and Wazuh are off until you
  enable them. Every step is written to the rules log (`<data dir>/rules/rules.log`).
- **Licences and credit.** Every hit from an upstream rule carries its author, source and licence.

If you find a way around any of these, treat it as a vulnerability and report it as described above.

## Verifying releases

Releases are built by GitHub Actions from a tag.

- **PyPI** packages are published with trusted publishing (OIDC, no stored token). Verify the build with the
  provenance attestations GitHub records for the release files:

  ```bash
  gh attestation verify <file> --repo morpheuslord/GPT_Vuln-analyzer
  ```

- **Container image** `ghcr.io/morpheuslord/gva` is pushed with an SBOM and max-mode provenance, and carries a
  GitHub build provenance attestation:

  ```bash
  gh attestation verify oci://ghcr.io/morpheuslord/gva:<tag> --repo morpheuslord/GPT_Vuln-analyzer
  ```

- Every GitHub Release lists its changelog entry and ships `THIRD_PARTY_NOTICES`.

## Security practices

See [docs/development/openssf.md](docs/development/openssf.md) for the full list with links to the files. In short:

- **Fuzzing:** Atheris harnesses under `fuzz/` run in CI through ClusterFuzzLite, plus Hypothesis property tests.
- **Static analysis:** CodeQL (Python, JavaScript and TypeScript), ruff with the bandit (`S`) rules, and mypy.
- **OpenSSF Scorecard** runs on a schedule and its results are public.
- **Dependabot** keeps GitHub Actions, Python (`uv`) and npm dependencies current.
- **Pinned actions:** workflows pin every action by full commit SHA and run with read-only token permissions.
- **Lockfiles:** `uv.lock` and the npm lockfiles pin dependencies.
- **Tests on every change**, with a regression test for each fixed vulnerability.

Fixed vulnerabilities are published as GitHub Security Advisories and noted in [CHANGELOG.md](CHANGELOG.md).
