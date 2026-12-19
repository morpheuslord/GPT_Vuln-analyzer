# Rule engine

`gva ingest` runs hundreds of rules over the logs it reads. A rule is a small file: it says
which logs it applies to, what to look for and how serious a match is. Rules come from three
places, and you can add your own.

```text
gva ingest ./logs                       # GVA pack, installed sources, your own folders
gva rules list --search ssh             # see what is available
gva rules show GVA-ING-021              # one rule, where it came from, what it can run on
gva ingest ./logs --rules-dir ./my-rules
```

Rules are data. Only declarative rules load: no downloaded rule ever runs code, and a rule file
cannot inject SQL.

## Where rules come from

| Place | What it is |
| --- | --- |
| The GVA pack | Bundled with GVA (MIT): the 17 [log triage](log-triage.md) rules and the cloud Sigma rules. |
| Rule sources | Upstream repositories, fetched on your machine with `gva rules update`. See [rule sources](rule-sources.md). |
| Your folders | `rule_dirs` in settings or `--rules-dir`. Any supported format. |

When two rules share an id, your folders win over sources, and sources win over the pack. Every
replacement is written to the rules log, and `gva rules show` says which file won.

## Formats

| Format | Files | What loads | What is skipped |
| --- | --- | --- | --- |
| Sigma | `.yml`, `.yaml` | Sigma rules, and correlations of type `event_count`, `value_count`, `value_sum` and `temporal_ordered`. SigmaHQ rules run unmodified when their fields map. | Filter rules, unordered `temporal`, correlation field aliases, extended conditions, correlations over several fields, rules that mix log sources, old aggregation conditions. |
| GVA native | `.json`, `.yaml` with `gva: 1` | The rule model as it is, 1 to 1000 rules per file. The GVA pack uses it. | Files that break the model. |
| Wazuh XML | `.xml` | `match`, `regex`, `field`, `srcip`, `user`, `url`, `frequency` and `timeframe` (as a count), `if_sid` and `if_group` parents in the same folder, `group`, `mitre`. Level 1 to 15 maps to info to critical. | Level 0 (silencing) rules, rules that depend on decoder output only, `if_matched_sid` or `if_matched_group` without a frequency, a parent that is missing, in another folder, looping or itself a frequency rule, DTD or entity declarations. |
| Elastic TOML | `.toml` | `query` rules in KQL (field:value, wildcards, AND/OR/NOT, numeric ranges) and `threshold` rules, windows from 1 second to 7 days. | EQL, ES\|QL, machine learning, new-terms, indicator-match and saved-query rules, deprecated rules, languages other than KQL, free-text and date-range queries, threshold cardinality, indices that map to no or several log sources. |
| ModSecurity | `.conf`, `.data` | OWASP CRS `SecRule` on the URI, filename, arguments, user agent and method; chained rules where every link maps. | Control rules (paranoia gates, exclusions, rules with no `msg`), request bodies and headers, variable expansion, unsupported operators and transformations, negated operators over several variables, regexes RE2 cannot run. |

Everything is turned into one internal rule, so the rest of this page applies to all formats.

## One rule, five ways

The same idea, "a request for `/.env`", in each format.

**Sigma** (`my-rules/env-probe.yml`):

```yaml
title: Request for a dotenv file
id: 5d1d6b7e-2c1a-4f0b-9a2e-3a6c7c4f9b10
status: stable
author: Your Name
level: medium
logsource:
  category: webserver
detection:
  selection:
    cs-uri-stem|endswith: /.env
  condition: selection
```

**GVA native** (`my-rules/env-probe.yml`, note `gva: 1`):

```yaml
gva: 1
id: local-env-probe
title: Request for a dotenv file
author: Your Name
level: medium
logsource: {product: gva, category: web}
detection:
  selection:
    path|endswith: /.env
  condition: selection
```

**Native with a threshold** (a correlation: ten or more in five minutes is medium, a hundred is high):

```yaml
gva: 1
id: local-env-probe-burst
title: Many dotenv probes from one client
level: medium
logsource: {product: gva, category: web}
detection:
  selection:
    path|endswith: /.env
  condition: selection
correlation:
  type: event_count
  group_by: [src]
  timespan_s: 300
  bands: {medium: 10, high: 100}
```

**Wazuh XML**:

```xml
<group name="web,">
  <rule id="100001" level="7">
    <if_sid>31100</if_sid>
    <url>/.env</url>
    <description>Request for a dotenv file</description>
    <mitre><id>T1083</id></mitre>
  </rule>
</group>
```

**Elastic TOML**:

```toml
[rule]
rule_id = "11111111-2222-3333-4444-555555555555"
name = "Request for a dotenv file"
type = "query"
language = "kuery"
query = 'url.path : "*/.env"'
severity = "medium"
```

**ModSecurity**:

```text
SecRule REQUEST_URI "@endsWith /.env" "id:100001,phase:1,deny,msg:'Request for a dotenv file',severity:'WARNING'"
```

`gva rules check PATH...` loads files with every loader and reports, per file, what loaded and
what was skipped and why.

## Which logs a rule applies to

A rule's `logsource` (`product`, `service`, `category`) is matched against
`src/gva/data/rules/logsources.yaml`, which names the GVA formats it can run on and the field map
to read fields through. Some examples:

| Sigma logsource | Runs on |
| --- | --- |
| `product: aws`, `service: cloudtrail` | `cloudtrail` |
| `category: webserver` or `proxy` | `web_access`, `alb`, `elb_classic`, `cloudfront`, `aws_waf` |
| `category: dns` | `route53_resolver`, `zeek_*`, `suricata_eve` |
| `category: firewall` | `vpc_flow`, `firewall_kv`, `azure_nsg_flow`, ... |
| `product: linux` | `syslog` |
| `product: windows` | `windows_json`, `windows_evtx` |
| `product: gva` | The GVA taxonomy below |

`gva rules show` lists the formats a rule can run on. A run reports rules that found no data of
those formats ("no data") so a quiet rule is not a mistake you cannot see.

## The GVA taxonomy

Rules written for GVA itself use `product: gva` and a category. These fields are available:

| Category | Fields |
| --- | --- |
| `network` | `src`, `dst`, `dport`, `action`, `state`, `bytes`, `denied`, `accepted`, `dst_is_public`, `src_is_public`, `src_is_private` |
| `web` | `src`, `code`, `path`, `target` (url-decoded path and query), `ua`, `host`, `method` |
| `dns` | `src`, `query`, `rcode`, `base_domain`, `label_entropy`, `longest_label`, `label_count` |
| `auth` | `outcome` (`success` or `failure`), `user`, `ip`, `format`, `message` |
| `app` | `source`, `message`, `is_error`, `severity_id` |

Several of these are virtual fields. Sigma cannot say "this domain label looks random" or "this
address is public", so GVA computes them for you: `label_entropy`, `longest_label`,
`dst_is_public`, `src_is_private`, `outcome` (read from sshd, PAM, Windows 4625, Entra and app
lines), `is_error` and the url-decoded `target`. Use them like any other field.

Field maps (`src/gva/data/rules/fieldmaps/`) connect a rule's field names to the stored record.
Each entry is one of four fixed forms: `raw:<path>` (the original record), `ocsf:<path>` (the
OCSF record), `col:<column>` or `virtual:<name>`. There is no raw SQL in a field map. Put your
own in `<rules dir>/fieldmaps/` to add or replace entries.

## Rule fields

| Field | Meaning |
| --- | --- |
| `id`, `title`, `description`, `author` | Who and what. Shown in every report. |
| `level` | `info`, `low`, `medium`, `high` or `critical`. |
| `logsource` | Which logs the rule applies to. |
| `detection` | The Sigma detection mapping, with a `condition`. |
| `correlation` | Optional: `type` (`event_count`, `value_count`, `value_sum`, `temporal`), `group_by`, `timespan_s`, `field`, `bands`, `sequence`. |
| `subject_fields` | For plain rules: group hits by these fields. |
| `tags`, `attack`, `references`, `falsepositives` | Metadata. `attack` ids are shown on findings. |
| `replaces` | Full id of a rule this one takes over (see below). |

## Overrides

Change a rule without editing its file, in `[settings.rules]`:

```toml
[settings.rules]
min_level = "low"
disabled_rules = ["sigmahq:*win_*", "attack.t1110"]

[settings.rules.overrides."GVA-ING-021"]
bands = { medium = 30, high = 200 }
timespan_s = 600

[settings.rules.overrides."sigmahq:5d1d6b7e-2c1a-4f0b-9a2e-3a6c7c4f9b10"]
level = "high"
```

| Override key | Effect |
| --- | --- |
| `enabled` | Switch the rule on or off. |
| `level` | Replace its severity. On a correlation rule with no `bands` given, the top band (highest threshold) is renamed to the new level, so its hits carry it; lower bands stay. Give `bands` too to set every band yourself. |
| `bands` | Replace the correlation thresholds. |
| `timespan_s` | Replace the window. |
| `group_by` | Replace the grouping fields. |

An unknown key is refused. `disabled_rules` takes a full id, a glob (`sigmahq:*aws*`) or a tag
(`attack.t1110`). `--disable-rule` and `--rule-option RULE.key=value` do the same for one run,
and `--list-rules` (or `gva rules list`) shows what is on.

## Rule ids and `replaces`

| Source | Id looks like |
| --- | --- |
| GVA pack | `GVA-ING-021` (also answers to `gva:GVA-ING-021`) |
| A source | `<source-id>:<upstream id>`, e.g. `sigmahq:<uuid>`, `crs:942100` |
| Your folders | `local:<id>` |

To replace a rule from a source with your own, give yours the full id in `replaces`:

```yaml
gva: 1
id: tighter-ssh-spray
replaces: sigmahq:5d1d6b7e-2c1a-4f0b-9a2e-3a6c7c4f9b10
...
```

The replacement is logged. If you only want to tune it, use an override instead.

## What gets skipped, and why

A rule is never loaded silently and left unable to match. If GVA cannot run it, the rule is
skipped with a reason, counted per source, and written to the rules log. The reasons, by what went wrong
(the log calls the stage `parse`, `map` or `compile`):

* **unmapped field X:** the rule uses a field the field map does not know.
* **unsupported logsource:** GVA does not store logs of that kind.
* **unsupported feature:** for example Wazuh rules that depend on a decoder with no mappable
  field, Elastic EQL, ML or new-terms rules, ModSecurity rules on request bodies (logs carry
  none), regexes that RE2 cannot run. The matrix above lists them per format.
* **too large, a link, or not readable:** files over 1 MB, symbolic links, bad encodings, folders
  with more than 20 000 rule files (only the first 20 000 are read).
* **compile error:** the rule could not be turned into a query.

`gva rules update --verbose` and `gva rules log --level debug` list every skip. A run's "What was analysed"
lists, per source, rules loaded, applicable, run and matched.

## Settings

All under `[settings.rules]`, or `GVA_RULES__<NAME>`.

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Run declarative rules at all. |
| `sources_url` | the repository's `rules/sources.toml` | Where `gva rules update` reads the source list (https only). |
| `enabled_sources`, `disabled_sources` | empty | Source ids to switch on or off on top of each source's default. |
| `sources` | empty | Your own sources, same shape as a list entry. |
| `rule_dirs` | empty | Folders of your own rules, any format. |
| `disabled_rules` | empty | Ids, globs or tags to switch off. |
| `overrides` | empty | Per-rule changes (see above). |
| `min_level` | `info` | Lowest level that runs. |
| `max_rows` | 2 000 000 | Most records one rule reads or returns: caps an event rule's matches and a correlation rule's input. |
| `time_budget_s` | 0 | Seconds for the whole rule phase; 0 is no limit. |
| `query_timeout_s` | 120 | Seconds for one rule's query. |
| `prompt` | `true` | Offer the first-run download. |

## Limits and order

Rules run in a fixed order: level high to low, then id. `max_rows` caps what one rule reads or returns;
`query_timeout_s` (default 120) stops one slow query; `time_budget_s` (default 0, unlimited)
stops the rule phase. Running out of budget is a warning in the report and the log. It never
fails the run or changes the exit code.

## Attribution

Every match from a rule that is not GVA's own shows the rule's author, source and licence, in
JSON, SARIF, Markdown, HTML, the terminal UI and the web UI: "Rule: *title* by *author*, *source*
(*licence*)". The Detection Rule License used by SigmaHQ requires this. See
[rule credits](rule-credits.md).
