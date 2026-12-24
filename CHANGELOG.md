# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Releases are tagged `vX.Y.Z` and pre-releases `vX.Y.ZaN`.

## [Unreleased]

### Security

- n8n node: its development dependencies move to `n8n-workflow` 3.7.3, which brings `axios` 1.22.0 and `zod` 4.6.7 and
  clears their security alerts. Neither is part of the published node, which uses the `n8n-workflow` of your n8n.

## [2.2.0] - 2026-12-24

A new look for the web UI, and a fix for secrets it kept in the browser. Everyone who uses the web UI should
upgrade. The REST API, the CLI and the terminal UI do not change, and every page and shortcut from 2.0.1 is
still there. There is no 2.1.0: this release follows 2.0.1.

### Security

- The web UI no longer keeps secrets typed on the Launch page. Once a run had started, 2.0.0 and 2.0.1 left out the
  "MFA code" field but saved the rest of the form in the browser tab's `sessionStorage`. That included the token
  given to `jwt`, and any password or key in a workflow's inputs or pasted YAML. It stayed there until the tab
  closed, where a script or an extension with access to the page could read it.
- The browser now stores only what you pick on that page: the tool, its choices and switches, the scope, the models.
  Nothing you type or paste is stored. The page itself remembers the last form until you reload it, without the MFA
  code, any input a tool marks as secret, and any text that looks like it holds a credential.
- Opening 2.2.0 in a tab removes what an earlier version saved there.
- Secret inputs, the MFA code and workflow inputs with a secret's name are hidden as they are typed, and a target
  that is or holds a secret is cleared when you pick another tool.
- `ingest` takes its MFA code only in the "MFA code" field. The second field among the tool's inputs is gone; the
  server always refused a run that sent a code that way.

### Added

- A severity bar on the ledger and the hypotheses. It shows how the findings spread and filters the list.
- A drawing on the run page that explains the reconciliation seal and filters by state.
- A strip on the Runs page that counts what is running, failed and waiting for review.
- A bar on the Diff page for new, resolved and unchanged findings.
- A "This run" slip on the Launch page that says in words what will be sent. It hides anything that looks like a secret.
- Settings for row height, motion and a sidebar that folds to icons. They are kept in the browser.

### Changed

- The web UI is black and white, in a light and a dark theme. Colour is used only for severity and for how a run
  or a check is doing, always with a word or a shape. The seal is drawn in ink: its left half is the measured
  result, its right half the model.
- Navigation moved from the top bar to a sidebar. Phones keep a top bar with a menu.
- The run page is denser. A run's facts sit in one block, progress and the activity log share a row, and ledger
  rows take two lines, so the findings start higher up and more of each title fits.
- The typeface is Barlow. Animations use GSAP and follow the system's reduced motion setting. GSAP is free to use
  but not open source; it is listed in `THIRD_PARTY_NOTICES`.
- The GitHub Action and the GitLab template run the `2.2.0` image by default.
- Docs: the web UI page has screenshots and says exactly what the browser keeps and what it never does.

### Fixed

- The run page no longer scrolls sideways on phones.
- A failed run whose event stream ended early no longer says "Finished" in its progress summary.
- Opening a finding on a small screen moves focus to it, and going back returns focus to its row.

### Upgrading

- Upgrade with `pip install -U 'gva-analyzer[all]'`, or pull the `2.2.0` image, then restart `gva gui` or
  `gva serve`.
- Reload or close browser tabs that still show the old web UI. The old copy of the form goes away when the new
  version loads in that tab, or when the tab closes.
- If you ran `jwt` on a live token, or a workflow with a password or key in it, from the Launch page on a shared
  computer or in a browser with extensions you do not trust, revoke that secret or let it expire.
- Nothing else needs to change: settings, workflows, scope files and API clients work as before.

## [2.0.1] - 2026-12-22

A security update. Every 2.0.0 user should upgrade. It clears all open code scanning alerts and changes how the
built-in TLS engine checks for TLS 1.0 and 1.1.

### Security

- The built-in TLS engine no longer builds an `ssl` context that allows TLS 1.0 or 1.1. It checks those versions
  by sending a single ClientHello and reading only the server's first answer: a ServerHello at that version means
  offered, an alert or another version means not offered. No old-version handshake is completed and nothing is
  sent after the ClientHello. Every `ssl` context it builds now has a TLS 1.2 floor.
- NTLM hashes in the wordlist audit are computed with GVA's own RFC 1320 MD4 instead of OpenSSL's, so the audit
  gives the same digests on every machine, including the many where OpenSSL 3 has no MD4. MD4 is only used to
  compare against hashes the user owns.
- The LLM output validator and the quarantine write their invisible, zero-width, bidi and control character
  classes as regex escapes. The set of characters they remove is unchanged.
- Tests: exact domain matching in scope fakes and host checks, a TLS 1.2 floor on the e2e HTTPS servers, CR and
  LF stripped from the echoed Origin header in the e2e target, and placeholder-only S3 buckets in workflow
  examples.

### Added

- `legacy_protocols` input for `gva scan tls` (default on). Turn it off to skip the TLS 1.0 and 1.1 ClientHello
  probes; both are then reported as not tested.

### Fixed

- With OpenSSL 3 the built-in engine almost always reported TLS 1.0 and 1.1 as "cannot tell". It now gives a
  real answer, and when a server speaks only TLS 1.0 its certificate is still read.
- CodeQL skipped `tests/tools/jwt/test_decoder.py` because it read a docstring as an encoding declaration.
- CodeQL now also runs on pushes to `main`, so alerts fixed by a merged pull request close straight away.
- `CHANGELOG.md` no longer defines a link with no section.

## [2.0.0] - 2026-12-19

2.0.0 rewrites the 1.x command-line tool and desktop GUI from the ground up. GVA is now a triage and bug-hunting
tool: deterministic analysis decides, a model can only add and flag findings, and nothing in it exploits a target.
Upgrading from 1.x is covered in the README.

### Added

- Hybrid pipeline shared by every tool: deterministic analysis, quarantine, blind LLM pass, reveal and
  reconcile, verification, aggregation and a findings ledger with separate confidence signals.
- Reconciliation states `AGREE`, `DET_ONLY`, `DET_DISPUTED`, `LLM_ONLY_SUPPORTED`, `LLM_ONLY_UNVERIFIED` and
  `CONFLICT`. The model can flag but never clear a finding.
- `--llm-mode blind-reveal|seeded|off`; deterministic-only mode works for every tool.
- Fourteen tools: `nmap`, `dns`, `subdomains`, `tls`, `http`, `jwt`, `geo`, `pcap`, `logs`, `config`, `hashes`,
  `api`, `score` and `correlate`.
- Ten curated `nmap` scan profiles, and three `geo` sources: ipgeolocation.io (with a key), InternetData and
  IP2Location.io, so `geo` works without any key.
- `gva ingest` for read-only triage of S3, Google Cloud Storage, Azure Blob and local folders.
- Local intel store (`gva intel update`): NVD, OSV, CISA KEV, EPSS, CWE, CAPEC, ATT&CK; CVSS and SSVC computed in code.
- Scope files and three safety tiers (`passive`, `safe_active`, `intrusive`) enforced before every contact.
- YAML workflow engine (`gva run`) with fan-out, conditions, retries, saved state and run-to-run diffs.
- REST API and web UI (`gva serve`, `gva gui`), terminal UI (`gva tui`), n8n node, GitHub Action and GitLab template.
- Reports in JSON, SARIF, Markdown and HTML.
- Container image on GHCR (amd64 and arm64) with nmap and testssl.sh, SBOM and provenance attestations.
- Documentation site (MkDocs Material) deployed to GitHub Pages.
- Release pipeline: tag to TestPyPI or PyPI through trusted publishing, container image and GitHub Release.
- `GVA_*` settings (`GVA_LLM_MODE`, `GVA_OPENAI__API_KEY`, `GVA_API_TOKEN`, ...). The 1.x variable names still work.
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
- Optional extras (`ingest`, `tui`, `web`, `pcap` and the cloud SDKs) are imported only when installed. A bare
  install starts and runs every command that does not need them, and a test checks this with every extra missing.
- The container image and the ClusterFuzzLite build pin their base images and `uv` by digest, install
  dependencies from a hash-locked export of `uv.lock`, and then install the GVA wheel on its own. Dependabot keeps
  the image digests, GitHub Actions, `uv` and npm dependencies current.
- The web UI moved to React Router 8, Vite 8, Vitest 5, msw 3, TanStack Table 9 and eslint-plugin-react-hooks 7.
  ESLint stays on 9 and TypeScript on 5.9 until their plugins support the next majors. The n8n node builds with
  TypeScript 7.

### Removed

- The 1.x code: `components/`, `package/`, `gpt_vuln.py`, `GVA_gui.py`, `install.sh`, `setup.cfg`,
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
- Code-scanning findings (Bandit, Pylint, markdownlint and Scorecard) are fixed in the code, not suppressed. SQL
  takes bound parameters, crash barriers catch named error families instead of `Exception`, XML is typed without
  importing `xml.etree`, private members have public accessors and seeded shuffles use `hashlib`. The rule
  validators still run `sigma check`, `suricata -T` and `yara` as subprocesses, which is what they are for.
- The n8n node forces `semver` 7.8.6 or later (GHSA-rfgr-cjwv-66j6).

## [1.x]

The 1.x line (last release 1.1.9, 2023-12-17) is the single-file CLI and desktop GUI that sent raw scan output to a
model. 2.0.0 supersedes it. Work merged after 1.1.9 but never released as 1.x was carried into 2.0.0 where it still
fits: several LLM providers, the nmap profiles, and the InternetData and IP2Location.io geo sources. See the
[1.x releases](https://github.com/morpheuslord/GPT_Vuln-analyzer/releases) and the git history up to tag `1.1.9`.

[Unreleased]: https://github.com/morpheuslord/GPT_Vuln-analyzer/compare/v2.2.0...HEAD
[2.2.0]: https://github.com/morpheuslord/GPT_Vuln-analyzer/compare/v2.0.1...v2.2.0
[2.0.1]: https://github.com/morpheuslord/GPT_Vuln-analyzer/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/morpheuslord/GPT_Vuln-analyzer/compare/1.1.9...v2.0.0
[1.x]: https://github.com/morpheuslord/GPT_Vuln-analyzer/releases/tag/1.1.9
