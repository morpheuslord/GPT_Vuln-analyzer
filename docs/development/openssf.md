# OpenSSF practices

GVA is registered for the [OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/18378) (project
18378) and is scored by [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/morpheuslord/GPT_Vuln-analyzer).
This page maps each Scorecard check and each "passing" criterion to the file that backs it, so the answers on
bestpractices.dev can be checked against the repository.

Status words used below:

- **Met**: the file exists on the main line today.
- **This build**: added by the rule-engine work on its branch; it counts once that branch is merged.
- **Owner action**: a setting only the repository owner can change on GitHub or bestpractices.dev.
- **Not yet**: the repository does not do this today.

## Scorecard checks

| Check | How GVA meets it | Status |
|---|---|---|
| Binary-Artifacts | No binaries are committed. Web assets are built in CI, not stored. | Met |
| Branch-Protection | Needs rules on `main` (required review, required status checks). See the owner actions below. | Owner action |
| CI-Tests | [`ci.yml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/.github/workflows/ci.yml) runs lint, mypy and pytest on every push and pull request. | Met |
| CII-Best-Practices | Project 18378 on bestpractices.dev, badge in the [README](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/README.md). Passes once the answers are submitted. | Owner action |
| Code-Review | Pull requests with review, enforced by branch protection. | Owner action |
| Contributors | Contributors from more than one organisation depend on the project history, not on a file. | Not yet |
| Dangerous-Workflow | No workflow uses `pull_request_target`. `ci.yml` interpolates `github.base_ref` (a branch name in this repository) into shell steps; moving it into `env` is part of the workflow clean-up. | Met, with one clean-up pending |
| Dependency-Update-Tool | `.github/dependabot.yml` covers GitHub Actions, Python and npm (`web/`). | This build |
| Fuzzing | Atheris harnesses in `fuzz/` run through ClusterFuzzLite (`.clusterfuzzlite/` and its workflows). Hypothesis property tests live in `tests/`. | This build |
| License | [`LICENSE`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/LICENSE), MIT. | Met |
| Maintained | Active commits and releases; nothing to configure. | Met |
| Packaging | [`release.yml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/.github/workflows/release.yml) publishes to PyPI with trusted publishing. | Met |
| Pinned-Dependencies | `release.yml` and `docs.yml` pin actions by full commit SHA. `ci.yml`, `nightly.yml` and `codacy.yml` still use tags today. The Dockerfile pins testssl.sh by version and sha256 (a base image digest is not pinned). `uv.lock` and the npm lockfiles pin packages. | This build for the remaining workflows |
| SAST | CodeQL (`codeql.yml`, Python and JavaScript/TypeScript) and ruff with the bandit `S` rules in [`pyproject.toml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/pyproject.toml). | This build (CodeQL) |
| SBOM | The container image is built with `sbom: true`. The Python release files do not ship a separate SBOM. | Met for the image, not yet for the wheel |
| Security-Policy | [`SECURITY.md`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/SECURITY.md) with a private reporting link, response times and scope. | Met |
| Signed-Releases | The image carries a build provenance attestation. Provenance for the Python dist files is added with `actions/attest-build-provenance`. | This build (dist files) |
| Token-Permissions | `release.yml` and `docs.yml` set `permissions: contents: read` at the top and grant write only per job. The other workflows are brought in line. | This build for the remaining workflows |
| Vulnerabilities | Dependabot alerts and updates, plus the regular `uv.lock` bumps. | This build |
| Webhooks | No repository webhooks are configured by the project. | Met |

## Best Practices "passing" criteria

### Basics

| Criterion | How it is met |
|---|---|
| `description_good`, `interact`, `contribution` | README and [docs site](https://morpheuslord.github.io/GPT_Vuln-analyzer/), and [`CONTRIBUTING.md`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/CONTRIBUTING.md) explain what GVA is and how to contribute through GitHub pull requests. |
| `contribution_requirements` | `CONTRIBUTING.md` and the [contributing page](../contributing.md) describe how to test and submit. The coding rules (ruff, mypy, tests) are in `pyproject.toml` and enforced in CI. |
| `floss_license`, `floss_license_osi`, `license_location` | MIT, in `LICENSE` at the repository root. |
| `documentation_basics`, `documentation_interface` | The docs site covers install, quick start, every tool, the CLI, REST API and the [API reference](../api-reference.md). |
| `sites_https` | GitHub, PyPI, GHCR and GitHub Pages are all served over HTTPS. |
| `discussion`, `english` | GitHub issues and pull requests; all project text is English. |
| `maintained` | See the Scorecard Maintained row. |

### Change control

| Criterion | How it is met |
|---|---|
| `repo_public`, `repo_track`, `repo_interim`, `repo_distributed` | A public git repository on GitHub with full history, work in branches and pull requests. |
| `version_unique`, `version_semver`, `version_tags` | Versions come from `v*` git tags through hatch-vcs and follow SemVer ([`release.yml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/.github/workflows/release.yml) refuses a non-clean version). |
| `release_notes`, `release_notes_vulns` | [`CHANGELOG.md`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/CHANGELOG.md) feeds each GitHub Release. Fixed vulnerabilities are named there with their advisory. |

### Reporting

| Criterion | How it is met |
|---|---|
| `report_process`, `report_tracker` | GitHub issues with templates in `.github/ISSUE_TEMPLATE/`. |
| `report_responses`, `enhancement_responses`, `report_archive` | Issues are answered on GitHub, and the tracker is a public archive. This is a maintainer habit, not a file. |
| `vulnerability_report_process` | [`SECURITY.md`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/SECURITY.md). |
| `vulnerability_report_private` | GitHub private vulnerability reporting. The link is in `SECURITY.md`; the setting must be switched on (owner action). |
| `vulnerability_report_response` | `SECURITY.md` promises acknowledgement within 7 days (the criterion asks for 14 or less). |

### Quality

| Criterion | How it is met |
|---|---|
| `build`, `build_common_tools`, `build_floss_tools` | `uv build` with hatchling and hatch-vcs, all FLOSS. See `pyproject.toml`. |
| `test`, `test_invocation`, `test_most` | A pytest suite in `tests/`, run with `uv run pytest`. Coverage is measured with `pytest-cov`. |
| `test_continuous_integration` | `ci.yml` runs on every push and pull request. |
| `test_policy`, `tests_are_added`, `tests_documented_added` | `CONTRIBUTING.md` asks for tests with each change, and pull requests run the tests their diff affects (`tests/affected.toml`). |
| `warnings`, `warnings_fixed`, `warnings_strict` | ruff (`E,F,I,B,UP,S,SIM,RUF`) and mypy run in CI and must be clean. |

### Security

| Criterion | How it is met |
|---|---|
| `know_secure_design`, `know_common_errors` | The project's threat model is written into the docs ([scope and safety](../concepts/scope-and-safety.md), [injection model](../concepts/injection-model.md)). The maintainer applies least privilege, input validation and fail-safe defaults. |
| `crypto_*` | GVA does not implement cryptography. It uses the TLS stack of Python and `httpx`, with certificate verification on. Criteria that do not apply are answered N/A on bestpractices.dev. |
| `delivery_mitm` | See the delivery section below. |
| `delivery_unsigned` | See the delivery section below. |
| `vulnerabilities_critical_fixed` | Fixed in the next release; the policy is in `SECURITY.md` (90 days at most). |
| `no_leaked_credentials` | `.env.example` holds placeholders only; secrets come from the environment. |

### Analysis

| Criterion | How it is met |
|---|---|
| `static_analysis`, `static_analysis_common_vulnerabilities`, `static_analysis_often`, `static_analysis_fixed` | ruff with bandit rules and mypy on every push; CodeQL on pushes, pull requests and a schedule (this build). |
| `dynamic_analysis` | Atheris fuzzing through ClusterFuzzLite and Hypothesis property tests (this build). |
| `dynamic_analysis_unsafe` | Not applicable: GVA is Python, which is memory-safe. Fuzzers still look for crashes, hangs and unsafe SQL. |
| `dynamic_analysis_enable_assertions`, `dynamic_analysis_fixed` | Tests run with assertions on, and anything the fuzzers find is fixed with a regression test. |

## Delivery: `delivery_mitm` and `delivery_unsigned`

`delivery_mitm` asks that the project deliver over a channel that resists man-in-the-middle attacks.
`delivery_unsigned` says a cryptographic hash must not be retrieved over HTTP and used without a signature check.

GVA meets both on three paths.

**The package and image**

- PyPI and GHCR are HTTPS only. Releases are published with PyPI trusted publishing (OIDC, no stored token).
- The image carries an SBOM and max-mode provenance, and a build provenance attestation. The Python dist files
  get one too (this build). Users check them with `gh attestation verify`.

**The Dockerfile**

- testssl.sh is downloaded from `https://github.com/...` and checked against a sha256 that lives in the
  Dockerfile itself, in this repository. The build stops if the value is empty or does not match. The hash is
  never fetched from the network.

**Rules fetched at runtime** (`gva rules update`)

- Every URL the rules code touches must be `https`: the source index, source repositories, archive URLs, the
  GitHub API used by `--latest`, and every redirect hop. The check is `FeedLoader.check_url`, compares the
  scheme case-insensitively (so `HTTP://` is refused too), and also covers user-added sources and a
  `sources_url` override. A refusal is logged and nothing is written.
- GVA never downloads a checksum file and trusts it. Integrity comes from the pinned commit SHA in
  `rules/sources.toml`. That index is read from GVA's own repository over HTTPS, or from the copy bundled in the
  provenance-attested release.
- The archive sha256 is logged and stored. A different digest for the same commit is logged as a warning.
- Downloaded content is capped (archive 200 MB, extracted 500 MB, 20,000 files, 1 MB per rule) and extraction
  refuses absolute paths, `..`, links and devices.
- Tests and a property test cover http URLs, http redirects and mixed-case schemes.
- The weekly `rules-bump.yml` workflow reads upstream over HTTPS only and opens a pull request; the owner
  merges it.

## Owner actions on GitHub

These cannot be done from the repository.

1. **Branch protection on `main`:** require pull request review (at least one approval), require the CI, CodeQL
   and Scorecard-relevant status checks, block force pushes and deletion. Scorecard's Branch-Protection and
   Code-Review checks depend on this.
2. **Private vulnerability reporting:** switch it on under Settings, Code security, so the link in `SECURITY.md`
   works.
3. **Scorecard publishing:** keep `publish_results: true` in the Scorecard workflow, and allow the workflow to
   write to the Security tab. Check the badge resolves after the first run.
4. **Dependabot and code scanning:** enable Dependabot alerts and security updates, and code scanning.
5. **bestpractices.dev:** keep the project 18378 answers in step with this page. Update them when a row above
   changes status, especially the "this build" items once they are merged.
6. **Release environments:** keep the `pypi` and `testpypi` environments with required reviewers, and the
   trusted publisher settings on PyPI.
7. **Commit signing (optional):** not required for the passing level.
