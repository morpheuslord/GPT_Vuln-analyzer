# OpenSSF practices

GVA is registered for the [OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/18378) (project
18378) and is scored by [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/morpheuslord/GPT_Vuln-analyzer).
This page maps each Scorecard check and each "passing" criterion to the file that backs it, so the answers on
bestpractices.dev can be checked against the repository.

Status words used below:

- **Met**: the file exists in the repository.
- **Owner action**: a setting only the repository owner can change on GitHub or bestpractices.dev.
- **Not yet**: the repository does not do this.

## Scorecard checks

| Check | How GVA meets it | Status |
|---|---|---|
| Binary-Artifacts | No binaries are committed. Web assets are built in CI, not stored. | Met |
| Branch-Protection | Needs rules on `main` (required review, required status checks). See the owner actions below. | Owner action |
| CI-Tests | [`ci.yml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/.github/workflows/ci.yml) runs lint, mypy and pytest on every push and pull request. | Met |
| CII-Best-Practices | Project 18378 on bestpractices.dev, badge in the [README](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/README.md). Passes once the answers are submitted. | Owner action |
| Code-Review | Pull requests with review, enforced by branch protection. | Owner action |
| Contributors | Contributors from more than one organisation depend on the project history, not on a file. | Not yet |
| Dangerous-Workflow | No workflow uses `pull_request_target`. `ci.yml` passes `github.base_ref` and the event name to its shell steps through `env`, never inline. | Met |
| Dependency-Update-Tool | `.github/dependabot.yml` updates GitHub Actions, Python (`uv`, so `uv.lock`) and npm (`web/` and `integrations/n8n/`) weekly, one grouped pull request per ecosystem. | Met |
| Fuzzing | Atheris harnesses in `fuzz/` (rule loaders, source list, archive extraction, compiler, log formats and parsers) run through ClusterFuzzLite: `cflite_pr.yml` for 5 minutes on pull requests that touch `src/`, `fuzz/` or `.clusterfuzzlite/`, and `cflite_batch.yml` for an hour every Monday. Hypothesis property tests live in `tests/`. | Met |
| License | [`LICENSE`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/LICENSE), MIT. | Met |
| Maintained | Active commits and releases; nothing to configure. | Met |
| Packaging | [`release.yml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/.github/workflows/release.yml) publishes to PyPI with trusted publishing. | Met |
| Pinned-Dependencies | Every workflow pins every action by full commit SHA (Dependabot keeps the SHAs current). The Dockerfile pins testssl.sh by version and sha256 (the base images are pinned by tag, not by digest). `uv.lock` and the npm lockfiles pin packages. | Met, except base image digests |
| SAST | CodeQL (`codeql.yml`, Python and JavaScript/TypeScript, on pushes, pull requests and weekly) and ruff with the bandit `S` rules in [`pyproject.toml`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/pyproject.toml). | Met |
| SBOM | The container image is built with `sbom: true`. The Python release files do not ship a separate SBOM. | Met for the image, not yet for the wheel |
| Security-Policy | [`SECURITY.md`](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/SECURITY.md) with a private reporting link, response times and scope. | Met |
| Signed-Releases | The wheel and sdist carry a build provenance attestation (`actions/attest-build-provenance` in `release.yml`), and so does the container image. | Met |
| Token-Permissions | Every workflow sets `permissions: contents: read` at the top and grants write only to the job that needs it (for example `attestations: write` for provenance, `security-events: write` for SARIF uploads, `pull-requests: write` for the pin bump). | Met |
| Vulnerabilities | Dependabot alerts and weekly updates for `uv.lock`, the Actions and the npm lockfiles. | Met |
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
| `static_analysis`, `static_analysis_common_vulnerabilities`, `static_analysis_often`, `static_analysis_fixed` | ruff with bandit rules and mypy on every push; CodeQL on pushes, pull requests and a schedule. |
| `dynamic_analysis` | Atheris fuzzing through ClusterFuzzLite (on pull requests and weekly) and Hypothesis property tests. See `fuzz/README.md`. |
| `dynamic_analysis_unsafe` | Not applicable: GVA is Python, which is memory-safe. Fuzzers still look for crashes, hangs and unsafe SQL. |
| `dynamic_analysis_enable_assertions`, `dynamic_analysis_fixed` | Tests run with assertions on, and anything the fuzzers find is fixed with a regression test. |

## Delivery: `delivery_mitm` and `delivery_unsigned`

`delivery_mitm` asks that the project deliver over a channel that resists man-in-the-middle attacks.
`delivery_unsigned` says a cryptographic hash must not be retrieved over HTTP and used without a signature check.

GVA meets both on three paths.

**The package and image**

- PyPI and GHCR are HTTPS only. Releases are published with PyPI trusted publishing (OIDC, no stored token).
- The image carries an SBOM and max-mode provenance, and a build provenance attestation. The Python dist files
  get one too. Users check them with `gh attestation verify`.

**The Dockerfile**

- testssl.sh is downloaded from `https://github.com/...` and checked against a sha256 that lives in the
  Dockerfile itself, in this repository. The build stops if the value is empty or does not match. The hash is
  never fetched from the network.

**Rules fetched at runtime** (`gva rules update`)

- Every URL the rules code touches must be `https`: the source index, source repositories, archive URLs, the
  GitHub API used by `--latest`, and every redirect hop. The check (`FeedLoader.check_url`, extended by
  `SourceFetcher.check_url`) compares the scheme case-insensitively (so `HTTP://` is refused too), also covers
  user-added sources and a `sources_url` override, and only lets `github.com`, `codeload.github.com`,
  `api.github.com` and `raw.githubusercontent.com` through, on the standard port and without embedded
  credentials. A refusal is logged and nothing is written.
- GVA never downloads a checksum or signature file and trusts it. Integrity comes from the pinned full commit
  SHA in `rules/sources.toml`. That list is read from GVA's own repository over HTTPS, or from the copy bundled
  in the provenance-attested release. A remote list can only move the `ref` and `folders` of a source the bundled
  copy already has; it cannot change a repository, licence or default, and a source only it offers stays off
  until the user enables it.
- The archive sha256 is logged and stored. A different digest for the same commit is logged as a warning.
- Downloaded content is capped (archive 200 MB, extracted 500 MB, 20,000 files, 1 MB per rule) and extraction
  refuses absolute paths, `..`, links and devices.
- Tests and a property test cover http URLs, http redirects and mixed-case schemes.
- The weekly `rules-bump.yml` workflow reads upstream over HTTPS only and opens a pull request; the owner
  merges it. It skips a source whose licence file changed and any source with `auto_bump = false` (Wazuh).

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
   changes status.
6. **Release environments:** keep the `pypi` and `testpypi` environments with required reviewers, and the
   trusted publisher settings on PyPI.
7. **Commit signing (optional):** not required for the passing level.
