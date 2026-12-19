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
ships inside the package as an offline fallback. `gva rules update` downloads the repository
copy from `sources_url` (`[settings.rules]`), validates it and logs the result. If it cannot be
reached, GVA uses the bundled copy and says so.

Installs live under `<data>/rules/sources/<id>/<commit>/`. Every `ref` must be a full 40-character
commit sha, for sources you add as well. The remote list may only move the `ref` and `folders` of a
source the bundled list already has; repository, licence, credit and whether a source is on by default
always come from the bundled copy, and each attempt to change them is logged. A source only the remote
list offers is shown but stays off until you run `gva rules source enable <id>`.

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
| `repo` | An `https://github.com/<owner>/<repo>` address. |
| `ref` | The commit to install. Branch names are allowed only for sources you add yourself. |
| `license` | An SPDX id, read from the upstream LICENSE file. An entry without one is rejected. |
| `credit` | The credit line shown in reports and `gva rules credits`. |
| `enabled_by_default` | Whether the source is on until you say otherwise. Sources with a non-permissive licence are off. |
| `folder.path` | A folder of the repository to keep. Only mapped folders are extracted. |
| `folder.format` | Which loader reads it: `sigma`, `native`, `wazuh_xml`, `elastic_toml` or `modsecurity`. |
| `folder.fieldmap` | Which field map the rules' fields go through. Defaults per format. |
| `folder.include`, `exclude` | Globs inside the folder. |
| `folder.logsource` | A logsource to use when the folder's rules do not carry one. |

## What `gva rules update` does

1. Fetches and validates the source list (or falls back to the bundled copy).
2. For each enabled source, downloads the archive of the pinned commit over HTTPS.
3. Logs the archive size and its SHA-256.
4. Extracts only the mapped folders, plus the upstream LICENSE and NOTICE files.
5. Loads every rule, counts what loaded and what was skipped, and prints the top reasons.
6. Records the install, so `gva intel status` shows `rules:<id>` beside NVD and KEV.

Each step is printed and written to the rules log. `--verbose` lists every skipped rule.

```text
gva rules update sigmahq              # one source
gva rules update --latest             # newest upstream commit instead of the pin
gva rules update --offline            # re-read what is installed, no network
gva intel update -s rules             # the same update, from the intel command
```

Installs live in `<data dir>/rules/<source-id>/<commit>/` with a `manifest.json` (the source
entry, commit, archive hash, time, files kept and files rejected with reasons). The previous
commit is kept for rollback; older ones are removed.

### Pins and `--latest`

Sources are pinned to a commit, so two people on the same GVA get the same rules. A weekly
workflow in GVA's repository finds each upstream's newest commit, checks its LICENSE has not
changed and opens a pull request that moves the pins; the maintainer reviews and merges it.
`gva rules update --latest` skips the wait: it resolves the newest commit on your machine, prints
it, logs it and records it in the manifest.

## Safety

Downloaded rules are hostile input.

* **HTTPS only.** Every address GVA fetches must be `https`, on every redirect hop. `http://`
  (in any capitalisation) is refused with a logged error and nothing is written. This covers the
  source list, source repositories, archives and the GitHub API used by `--latest`.
* **No separate checksum file.** GVA never downloads a hash or signature file and trusts it.
  The pinned commit is the integrity check. The archive hash is logged and stored, and if the same
  commit later gives a different hash, that is logged as a warning.
* **Safe extraction.** Absolute paths, `..`, symbolic and hard links and devices are refused. Limits:
  archive 200 MB, 500 MB extracted, 20 000 files per source, 1 MB per rule file. A failed install
  is removed and the previous one is kept.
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

Or in settings, using the same shape as the list:

```toml
[[settings.rules.sources]]
id = "acme"
name = "Acme rules"
repo = "https://github.com/acme/our-rules"
ref = "main"
license = "MIT"
credit = "Acme security team"
enabled_by_default = true
folders = [{ path = "detections", format = "sigma" }]
```

The same checks apply: HTTPS only, safe extraction, size limits. For rules on your own disk,
skip all of this and use `rule_dirs` (see [rule engine](rules.md)).

Switch sources on or off with `enabled_sources` and `disabled_sources`, with
`gva rules source enable|disable ID`, or `--rules-dir` for a single run.

## First run

When no upstream source is installed, `gva ingest` asks once:

```text
No upstream rules installed. Download SigmaHQ and OWASP CRS rules now (about N MB, logged to <path>)? [y/N]
```

It asks only when stdin and stdout are terminals and you did not pass `--quiet`. CI and scripts are never asked; they get a hint in "What was analysed"
and in the rules log. Answering `n` is remembered, so you are asked once. `--no-prompt` or
`GVA_RULES__PROMPT=false` turns the question off. A `y` runs the same update as
`gva rules update`, with the same output.

## The rules log

Everything above is written to `<data dir>/rules/rules.log`, one JSON object per line, rotated by
size. It records fetches, extraction decisions, loads and skips with reasons, overrides and
precedence decisions, and for each ingest run the rules run, the rules with no data, hits, slow
rules, failed queries and budget stops.

```text
gva rules log --tail 50
gva rules log --kind fetch --source sigmahq
gva rules log --level warning --json
```

GVA's Python loggers under `gva.rules.*` carry the same events.

## Commands

| Command | What it does |
| --- | --- |
| `gva rules update [SOURCE...] [--latest] [--offline] [--verbose]` | Fetch the list and sources, load the rules. |
| `gva rules list [--source --format --level --logsource --search --enabled/--disabled --json]` | List rules, including `GVA-ING-001` to `005`. |
| `gva rules show RULE_ID [--json]` | The full rule, its provenance and credit, overrides, which file won, which formats it runs on. |
| `gva rules check PATH... [--format F]` | Validate your own rule files with every loader. |
| `gva rules credits [--json]` | Every installed source: credit, licence, repository, commit. |
| `gva rules sources` | Listed sources, installed and enabled state. |
| `gva rules source add\|remove\|enable\|disable` | Manage your sources. |
| `gva rules log [--tail N --kind K --source S --level L --json]` | Read the rules log. |

On `gva ingest`: `--rules-dir PATH` (repeatable; `--sigma-dir` still works as an alias),
`--disable-rule`, `--rule-option`, `--list-rules` and `--no-prompt`.
