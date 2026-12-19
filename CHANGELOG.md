# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Pre-releases are tagged `3.0.0aN`.

## [Unreleased]

### Added

- Hybrid pipeline shared by every tool: deterministic analysis, quarantine, blind LLM pass, reveal and
  reconcile, verification, aggregation and a findings ledger with separate confidence signals.
- Reconciliation states `AGREE`, `DET_ONLY`, `DET_DISPUTED`, `LLM_ONLY_SUPPORTED`, `LLM_ONLY_UNVERIFIED` and
  `CONFLICT`. The model can flag but never clear a finding.
- `--llm-mode blind-reveal|seeded|off`; deterministic-only mode works for every tool.
- Fourteen tools: `nmap`, `dns`, `subdomains`, `tls`, `http`, `jwt`, `geo`, `pcap`, `logs`, `config`, `hashes`,
  `api`, `score` and `correlate`.
- `gva ingest` for read-only triage of S3, Google Cloud Storage, Azure Blob and local folders.
- Local intel store (`gva intel update`): NVD, OSV, CISA KEV, EPSS, CWE, CAPEC, ATT&CK; CVSS and SSVC computed in code.
- Scope files and three safety tiers (`passive`, `safe_active`, `intrusive`) enforced before every contact.
- YAML workflow engine (`gva run`) with fan-out, conditions, retries, saved state and run-to-run diffs.
- REST API and web UI (`gva serve`, `gva gui`), terminal UI (`gva tui`), n8n node, GitHub Action and GitLab template.
- Reports in JSON, SARIF, Markdown and HTML.
- Container image on GHCR (amd64 and arm64) with nmap and testssl.sh, SBOM and provenance attestations.
- Documentation site (MkDocs Material) deployed to GitHub Pages.
- Release pipeline: tag to TestPyPI or PyPI through trusted publishing, container image and GitHub Release.
- `GVA_*` settings (`GVA_LLM_MODE`, `GVA_OPENAI__API_KEY`, `GVA_API_TOKEN`, ...). The 2.x variable names still work.
- Test suite with diff-based test selection on pull requests, and an evaluation harness.
- Live progress everywhere: `stage` and `progress` run events (task, current, total, unit, item, done,
  percent) from the pipeline, tools, ingest and intel downloads. `gva scan`, `gva run`, `gva ingest` and
  `gva intel update` draw bars on a terminal and plain lines in CI on stderr, with `--progress auto|bar|plain|off`,
  `-v/--verbose` and `[settings.progress]` (`GVA_PROGRESS__*`). The API streams the same events at
  `/runs/{id}/events`, the terminal UI shows a bar per task under its stage grid, `gva serve`, `gva gui` and
  `gva tui` say where progress shows when they start, and the GitHub Action and GitLab template take
  `progress` and `verbose` settings.
- "What was analysed" for every report: each tool's coverage (summary, counts, masked sample lines,
  why nothing was read, whether a dry run stored anything), or one built from its facts when a tool
  gives none. `gva scan`, `gva run` and `gva ingest` print it after the findings, print
  `No findings in <tool> on <subject>: ...` instead of an empty table, and say `Dry run: nothing was stored`.
  `--coverage/--no-coverage` and `[settings.coverage]` (`show`, `sample_lines`, `in_reports`;
  `GVA_COVERAGE__*`) control it. Markdown, HTML, JSON and SARIF reports gain the section, `GET /runs/{id}`
  returns `coverage`, and the web UI and terminal UI show it on a finished run.
- Log triage for `gva ingest`: 17 rules (`GVA-ING-020` to `061`) for network and firewall, web, DNS, sign-in and
  application logs; three new formats (`json_app`, `firewall_kv`, `web_error`, 25 in all); `[settings.triage]`
  and the `--disable-rule`, `--rule-option`, `--format-map` and `--list-rules` flags.
- Rule engine: declarative rules in Sigma (including correlation), GVA native JSON/YAML, Wazuh XML, Elastic
  TOML and ModSecurity formats, compiled to SQL on the run's store, with field maps, virtual fields, per-rule
  overrides, `replaces`, precedence (your folders over sources over the bundled pack) and a time budget.
  Rules that cannot run are skipped with a reason, never loaded silently.
- Rule sources: `rules/sources.toml` lists upstream rule repositories (SigmaHQ, OWASP CRS, and opt-in Elastic
  detection-rules and Wazuh), pinned by commit. `gva rules update` fetches them on the user's machine; nothing
  is copied into this repository. `gva ingest` asks once on a terminal before the first download and never
  fetches on its own otherwise.
- `gva rules` commands: `update`, `list`, `show`, `check`, `credits`, `sources`, `source add|remove|enable|disable`
  and `log`; `gva intel update -s rules` and `rules:<id>` entries in `gva intel status`.
- A rules log (`<data dir>/rules/rules.log`) that records every fetch, extraction, load, skip, override and run.
- Author, source and licence on every match from a non-GVA rule, in JSON, SARIF, Markdown, HTML, the terminal UI
  and the web UI. New docs: log triage, rule engine, rule sources and rule credits.
- Fuzz harnesses (Atheris) and property tests (Hypothesis) for the rule loaders, the source list, the archive
  extractor, the compiler and the log format detectors and parsers; ClusterFuzzLite on pull requests and weekly.
- OpenSSF: Scorecard workflow, CodeQL, Dependabot (Actions, `uv`, npm), CODEOWNERS, every workflow action pinned
  by commit SHA with read-only token permissions, release provenance attestations for the wheel, sdist and
  image, and a weekly workflow that proposes new rule pins. A new project logo and the OpenSSF Best Practices
  badge (project 18378) are in the README.

### Changed


- The package is now `GVA-Analyzer` on PyPI (`pip install "gva-analyzer[all]"`) with a `src/gva` layout, built with
  hatchling, versions from git tags. The command and the import package are both `gva`.
- Requires Python 3.11 or newer.
- Providers are accessed through Pydantic AI (OpenAI, Anthropic, Gemini, Ollama).
- The deliberation agent became an aggregator: no debate rounds, k-of-n agreement, verified minority claims kept.
- The rule-based `gva ingest` detections run through one rule engine. The 17 triage rules and the bundled Sigma
  rules are files in the GVA rule pack (`src/gva/data/rules/gva/`) with the same ids and defaults.
  `[settings.triage]`, `--disable-rule`, `--rule-option` and `--sigma-dir` keep working; `--sigma-dir` is now an
  alias of `--rules-dir`. A few rules differ slightly from the old Python ones (one hit per source for
  `GVA-ING-032`, `034` and `061`, a 7-day window for `024` and `040`, `052` as a sequence, no `min_sources` for
  `023`); see the log triage page.
- `DetectorHit.rule_source` accepts a source id as well as `sigma` and `gva`, and gains author, licence, pack and
  format fields. Existing values stay valid.

### Removed

- The 2.x code: `components/`, `package/`, `gpt_vuln.py`, `GVA_gui.py`, `install.sh`, `setup.cfg`,
  `requirements.txt`, and the bundled `outputs/` and `lists/` folders.
- The customtkinter desktop app (replaced by the web UI and the terminal UI) and the numbered `--menu` modes.
- The password cracking mode. The `hashes` tool audits hash and password weakness instead, with an optional
  local-only wordlist audit of hashes you own.

### Security

- Attacker-controlled text is quarantined and normalised before any model sees it; models get no shell,
  network or scan-launching tools; identifiers and scores are never generated by a model.
- The API binds to loopback by default and refuses a non-loopback bind without `GVA_API_TOKEN`.
- Upstream rules are fetched over HTTPS only, on every redirect hop (`http://` in any capitalisation is refused),
  from GitHub hosts only, and no separate checksum file is ever trusted: the pinned commit is the integrity check, and the archive
  SHA-256 is logged.
- Archive extraction refuses absolute paths, `..`, links and devices, and caps the archive (200 MB), the
  extracted size (500 MB), the file count (20 000) and each rule file (1 MB). A failed install keeps the
  previous one.
- A remote source list can only move the `ref` and `folders` of sources GVA already ships; new remote sources
  stay off until you enable them. Elastic and Wazuh are opt-in, and Wazuh is pinned by hand to v4.14.11.
- Downloaded rules are declarative only: no code runs, field maps allow four fixed forms and no raw SQL, XML goes
  through defusedxml and YAML through the YAML guard.

## [2.x]

The 2.x line is the single-file CLI and desktop GUI that sent raw scan output to a model. It is superseded by 3.0.
See the git history before the `v3` branch for its changes.

[Unreleased]: https://github.com/morpheuslord/GPT_Vuln-analyzer/compare/main...v3
