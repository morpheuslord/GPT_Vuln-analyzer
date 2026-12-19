# Rule sources

Most of GVA's rules are not in GVA's repository. They live in public rule repositories
(SigmaHQ, OWASP CRS and others) and GVA fetches them to your machine when you ask. This keeps the
repository small and the credit with the authors.

```text
gva rules update                 # fetch the source list and every enabled source
gva rules sources                # what is listed, installed and enabled
gva rules credits                # who wrote what you have installed
gva rules log --tail 30          # exactly what happened
```

`gva ingest` never fetches on its own. It uses what is installed. The one exception is the
first-run question below, and only after you answer `y`.

## The source list

The list of sources is a small TOML file in GVA's repository, `rules/sources.toml`, and a copy
ships inside the package (`src/gva/data/rules/sources.toml`) as an offline fallback. `gva rules update`
downloads the repository copy from `sources_url` (`[settings.rules]`), validates it and logs the result.
If it cannot be reached, or any entry in it is invalid, GVA uses the bundled copy and says so.

Every `ref` must be a full 40-character lowercase commit sha, for sources you add as well. Every
repository must be `https://github.com/<owner>/<repo>`.

### What the remote list may change

The remote list is not trusted with everything. It may only move the `ref` and the `folders` of a
source the bundled list already has. Repository, licence, credit, name, branch and whether a source
is on by default always come from the bundled copy, and each attempt to change one is logged as a
warning. A source that only the remote list offers is shown in `gva rules sources`, but it stays off
until you run `gva rules source enable <id>`. A push to the list therefore cannot switch on Elastic
or Wazuh, repoint a source at another repository or add one that downloads by itself.

The last remote list's extra sources are kept in `remote_sources.json` in the rules folder, so
`gva rules source enable <id>`, `gva rules update <id>` and ingest work for them afterwards, offline
too. A remote source whose id is one of yours (or repeats an earlier one) is logged and dropped; your
source always wins. The licence file is read only from inside the unpacked archive and only up to 1 MB.
If an update installs a commit that loads no rules while the previous install did, the new install is
removed, the previous one stays active and the update reports the rollback.

An entry looks like this:

```toml
[[sources]]
id = "sigmahq"
name = "SigmaHQ"
repo = "https://github.com/SigmaHQ/sigma"
ref = "<40-character commit sha>"
license = "DRL-1.1"
license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
credit = "SigmaHQ and contributors"
homepage = "https://sigmahq.io"
enabled_by_default = true

  [[sources.folders]]
  path = "rules/cloud/aws"
  format = "sigma"
  fieldmap = "sigma"
  include = ["**/*.yml"]
  exclude = []
```

| Key | Meaning |
| --- | --- |
| `id` | Lowercase letters, digits, `_` and `-`, 2 to 32 characters. `gva` and `local` are reserved. |
| `name`, `homepage` | Shown in listings. `homepage` must be an https address. |
| `repo` | An `https://github.com/<owner>/<repo>` address. Other hosts are refused. |
| `ref` | The commit to install: a full 40-character sha. |
| `branch` | The branch `--latest` follows (default `main`). |
| `auto_bump` | `false` keeps the weekly pin bump away from this source (default `true`). |
| `license`, `license_url` | An SPDX id (for example `Apache-2.0`) and an https link to the licence. An entry without a valid one is rejected. |
| `license_file`, `license_sha256` | The licence file at the repository root and its hash when the pin was written. A different hash at install time is logged as a warning. |
| `credit` | The credit line shown in reports and `gva rules credits`. |
| `enabled_by_default` | Whether the source is on until you say otherwise. Elastic (not open source) and Wazuh (copyleft) are off. |
| `note` | A free-text warning shown with the source. |
| `folder.path` | A folder of the repository to keep. Only mapped folders are extracted. |
| `folder.format` | Which loader reads it: `sigma`, `native`, `wazuh_xml`, `elastic_toml` or `modsecurity`. |
| `folder.fieldmap` | Which field map the rules' fields go through. Defaults per format. |
| `folder.include`, `exclude` | Globs inside the folder. |
| `folder.logsource` | A logsource to use when the folder's rules do not carry one. Sigma rules get it before parsing; other formats get it after. |

## What `gva rules update` does

1. Fetches and validates the source list (or falls back to the bundled copy).
2. For each enabled source, downloads the archive of the pinned commit over HTTPS.
3. Logs the archive size and its SHA-256.
4. Extracts only the mapped folders, plus the upstream LICENSE and NOTICE files.
5. Loads every rule, counts what loaded and what was skipped, and prints the top reasons.
6. Records the install, so `gva intel status` shows `rules:<id>` beside NVD and KEV.

Each step is printed and written to the rules log. `--verbose` also shows the debug lines, one per skipped rule.

```text
gva rules update sigmahq              # one source
gva rules update --latest             # newest upstream commit instead of the pin
gva rules update --offline            # re-read what is installed, no network
gva intel update -s rules             # the same update, from the intel command
```

Installs live in `<data dir>/rules/sources/<source-id>/<commit>/` with a `manifest.json` (the
source entry, commit, archive hash, licence hash, time, files kept and files rejected with
reasons). The newest two installs are kept for rollback; older ones are removed. A source you
switch on or off with `gva rules source enable|disable` is remembered in `<data dir>/rules/state.toml`, and
sources you add are kept in `<data dir>/rules/user_sources.json`.

### Pins and `--latest`

Sources are pinned to a commit, so two people on the same GVA get the same rules. A weekly
workflow (`rules-bump.yml`) finds each upstream's newest commit and opens a pull request that moves
the pins in both copies of `sources.toml`. It leaves a source alone when its LICENSE file no longer
matches the recorded hash, or when `auto_bump` is off, and says so in the pull request. The
maintainer reviews and merges it.
`gva rules update --latest` skips the wait: it resolves the newest commit on your machine, prints
it, logs it and records it in the manifest. Wazuh is the exception to the weekly bump: it is pinned
to the v4.14.11 release by hand (`auto_bump = false`), because newer `main` branches moved the
rules out of `ruleset/rules`. `--latest` still follows its branch if you ask for it.

## Safety

Downloaded rules are hostile input.

* **HTTPS only.** Every address GVA fetches must be `https`, on every redirect hop. `http://`
  (in any capitalisation) is refused with a logged error and nothing is written. This covers the
  source list, source repositories, archives and the GitHub API used by `--latest`, and also a
  `sources_url` you set yourself.
* **Host allow-list.** Only `github.com`, `codeload.github.com`, `api.github.com` and
  `raw.githubusercontent.com` are contacted, on the standard port and without embedded
  credentials. A redirect to any other host is refused.
* **No downloaded checksum is trusted.** GVA never downloads a hash or signature file and relies
  on it. The pinned commit is the integrity check. The archive hash is logged and stored, and if the
  same commit later gives a different hash, that is logged as a warning.
* **Safe extraction.** Absolute paths, `..`, symbolic and hard links, devices and duplicate names are
  refused. Limits: archive 200 MB, 500 MB kept, 1 GB expanded in total (a gzip bomb stops here),
  20 000 files per source, 1 MB per rule file (a larger file is skipped and listed). An archive with
  no files in the mapped folders is refused. A failed install is removed and the previous one is kept.
* **Declarative only.** No code from a source ever runs. XML is read with defusedxml, YAML with
  the YAML guard, TOML with `tomllib`, and values reach the database only through the hardened
  query builder.

## Adding your own source

```text
gva rules source add https://github.com/acme/our-rules --path detections --format sigma --ref main \
    --license MIT --credit "Acme security team"
gva rules source disable sigmahq
gva rules source enable elastic
gva rules source remove acme
```

`--ref` takes a commit sha or a branch (default `main`); a branch is resolved to its newest commit once,
over HTTPS, and that commit is pinned. `--license` defaults to `NOASSERTION`, so pass the real SPDX id.

Or in settings, using the same shape as the list (a full commit sha for `ref`, and the licence and
home links are required):

```toml
[[settings.rules.sources]]
id = "acme"
name = "Acme rules"
repo = "https://github.com/acme/our-rules"
ref = "<40-character commit sha>"
license = "MIT"
license_url = "https://github.com/acme/our-rules/blob/main/LICENSE"
homepage = "https://github.com/acme/our-rules"
credit = "Acme security team"
enabled_by_default = true
folders = [{ path = "detections", format = "sigma" }]
```

The same checks apply: HTTPS and GitHub only, safe extraction, size limits. A source whose id is
already in the list is ignored and logged. For rules on your own disk,
skip all of this and use `rule_dirs` (see [rule engine](rules.md)).

Switch sources on or off with `enabled_sources` and `disabled_sources`, with
`gva rules source enable|disable ID`, or `--rules-dir` for a single run.

## First run

When no upstream source is installed, `gva ingest` asks once:

```text
No upstream rules installed. Download SigmaHQ and OWASP CRS rules now (about N MB, logged to <path>)? [y/N]
```

It asks only when stdin and stdout are terminals, the `CI` environment variable is not set and you did not
pass `--quiet`. CI and scripts are never asked; they get a hint in "What was analysed" and in the
rules log. The default answer is no. Answering `n` is remembered (a `.prompted` marker in
`<data dir>/rules/`), so you are asked once. `--no-prompt` or
`GVA_RULES__PROMPT=false` turns the question off. A `y` runs the same update as
`gva rules update`, with the same output.

## The rules log

Everything above is written to `<data dir>/rules/rules.log`, one JSON object per line, rotated by
size (5 MB per file, three backups: `rules.log`, `rules.log.1` to `.3`). It records fetches, extraction
decisions, loads and skips with reasons, overrides and precedence decisions, and for each ingest run the
rules run, the rules with no data, hits, slow rules, failed queries and budget stops.

Each line has `time`, `kind`, `level` and `message`, plus fields such as `source`, `url`, `sha256` and
`commit`. The kinds are `fetch`, `extract`, `install`, `index`, `load`, `skip`, `replace`, `run`,
`prompt`, `list`, `show`, `check` and `credits`. Skips are logged at `debug` level, so use
`--level debug` to read them.

```text
gva rules log --tail 50
gva rules log --kind fetch --source sigmahq
gva rules log --level warning --json
```

GVA's Python loggers under `gva.rules.*` carry the same events.

## Commands

| Command | What it does |
| --- | --- |
| `gva rules update [SOURCE...] [--latest] [--offline] [--verbose] [--quiet] [--no-color]` | Fetch the list and sources, load the rules. Exits non-zero when a source fails. |
| `gva rules list [--source --format --level --logsource --search --enabled/--disabled --json]` | List every rule that would run. |
| `gva rules show RULE_ID [--json]` | The full rule, its provenance and credit, overrides, which file won, which formats it runs on. |
| `gva rules check PATH... [--format F] [--json]` | Validate your own rule files with every loader. |
| `gva rules credits [--json]` | Every installed source: credit, licence, repository, commit. |
| `gva rules sources [--json]` | Listed sources, installed and enabled state. Never uses the network. |
| `gva rules source add REPO --path P --format F [--ref R --license L --credit C --id I]` | Add a source of your own. |
| `gva rules source remove\|enable\|disable ID` | Remove one of yours, or switch any source on or off. |
| `gva rules log [--tail N --kind K --source S --level L --json]` | Read the rules log. |

On `gva ingest`: `--rules-dir PATH` (repeatable; `--sigma-dir` still works as an alias),
`--disable-rule`, `--rule-option`, `--list-rules` and `--no-prompt`.
