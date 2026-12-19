# Log triage

The API detectors read CloudTrail, Azure and GCP audit records. Log triage reads everything
else a store holds: firewall and flow logs, web logs, DNS logs, sign-in lines and plain
application logs. It finds the usual things a person would look for first, such as a port scan,
a brute-force burst or a request with `../../etc/passwd` in it.

```text
gva ingest ./logs
gva ingest ./logs --list-rules
gva ingest ./logs --disable-rule GVA-ING-024 --rule-option GVA-ING-021.medium=30
gva ingest ./logs --format-map '*.log=web_access'
```

Triage is deterministic. Each rule is a fixed check with typed options, it reads the run's
store read-only, and it never decides anything for a model. A finding cites up to 20 records
and the total count.

## New formats

Three formats were added for triage, so there are now 25 in all (see [formats](formats.md)):

| Name | Reads |
| --- | --- |
| `json_app` | Structured JSON application logs (one object per line with a message, level and time). |
| `firewall_kv` | `key=value` firewall lines from iptables, ufw and nftables. |
| `web_error` | nginx and Apache error logs. |

Time stamps in these logs come in mixed layouts, so GVA tries several (an `auto_time`
transform) and keeps the first that fits. Lines that no format matches are still stored raw,
and the application rules read them.

## The 17 rules

Rule ids run from `GVA-ING-020` to `GVA-ING-061`. The window is five minutes unless stated.
"Medium / high" are the counts that set the severity.

| Rule | Family | What it finds | Default options |
| --- | --- | --- | --- |
| `GVA-ING-020` | network | Many refused connections from one source. | 50 / 500 |
| `GVA-ING-021` | network | One source reached many ports on one host (port scan). | 20 / 100 ports |
| `GVA-ING-022` | network | One source reached many hosts on one port (host sweep). | 20 / 100 hosts |
| `GVA-ING-023` | network | An admin, database or cache port accepted traffic from a public address. | high |
| `GVA-ING-024` | network | A private host sent a large volume to one public address. | 1 GB / 10 GB over 7 days |
| `GVA-ING-030` | web | Many 404 responses for one client (path guessing). | 50 / 500 |
| `GVA-ING-031` | web | Many 401 or 403 responses for one client. | 20 / 200 |
| `GVA-ING-032` | web | SQL injection, traversal, XSS, Log4Shell, command injection, SSRF or sensitive-file patterns in a URL. | medium, high when the server answered 2xx |
| `GVA-ING-033` | web | Many 5xx responses for one host. | 50 / 500 |
| `GVA-ING-034` | web | A user agent that names a vulnerability scanner or brute-force tool. | medium |
| `GVA-ING-040` | dns | Long or high-entropy subdomains of one domain: tunnelling or exfiltration. | 10 / 100 names over 7 days (label 40 characters, or 20 with entropy 3.8) |
| `GVA-ING-041` | dns | Many NXDOMAIN answers for one client. | 100 / 1000 |
| `GVA-ING-050` | auth | Many failed sign-ins from one source (sshd, PAM, Windows 4625, Entra, app logs). | 10 / 100 |
| `GVA-ING-051` | auth | One source failed against many accounts (password spray). | 10 accounts in 1 hour |
| `GVA-ING-052` | auth | A source that failed five times, then signed in. | 1 hour |
| `GVA-ING-060` | app | Many error lines in one log. | 50 / 500 |
| `GVA-ING-061` | app | Lines that point at an attack: SQL errors, bad tokens, deserialisation, `sudo` and `su` use. | low, medium or high by pattern |

`GVA-ING-001` to `005` and `010` (the API detectors) are described in
[detectors](detectors.md). The ids are stable; reports and `--fail-on` gates can rely on them.

Since the rule engine landed, these 17 rules are files in the GVA rule pack and the Python
rule classes are gone. The ids, titles and defaults are the same, and you can read or edit them.
See [rule engine](rules.md).

The rules are data, so the old per-rule lists (`ports`, `agents`, `extra_patterns`,
`disabled_patterns`, `allow_domains` and the like) are no longer options. A setting that still names
one is ignored with a warning in the rules log. To change what a rule looks for, copy
its file into one of your rule folders and edit the selections; give the copy the same id (or
`replaces:`) so it takes over. The overrides that remain are `enabled`, `level`, `bands`,
`timespan_s` and `group_by`; see [overrides](rules.md#overrides).

## How the GVA pack differs from the old Python rules

A few rules behave a little differently now. These differences were reviewed and accepted:

| Rule | Difference |
| --- | --- |
| `GVA-ING-032`, `061`, `034` | One hit per source, not one per source and pattern (or agent name). `032` still escalates to high when a 2xx was served; `061` keeps its low, medium and high pattern groups. The pattern or agent name is no longer in the title. |
| `GVA-ING-024`, `040` | The count runs over a 7-day window instead of the whole run. This is the longest window the rule model allows. |
| `GVA-ING-052` | A sequence: five failures from one source, then a success, inside one hour. `min_failures` is no longer a knob; edit the `sequence` in a copy of the rule. |
| `GVA-ING-050`, `033` | Same subjects as before: `050` groups by source IP, else `user <name>`, and skips sign-ins naming neither; `033` groups by host, else by log format. They now do it through the `actor` and `web_host` fields of the GVA field map, so a copy of the rule can group by them too. |
| `GVA-ING-023` | There is no `min_sources` option. Flows with no logged action from a GCP VPC flow log still count as accepted, as before. |

## Settings

Everything is a setting. Put it in `[settings.triage]` or set `GVA_TRIAGE__<NAME>`.

```toml
[settings.triage]
disabled_rules = ["GVA-ING-024", "GVA-ING-061"]
disabled_formats = ["web_error"]
min_confidence = 0.6
max_rows = 2000000

[settings.triage.rules."GVA-ING-021"]
medium = 30
window_s = 600

[settings.triage.format_overrides]
"*.log" = "web_access"
```

| Setting | What it does |
| --- | --- |
| `enabled` | Run the triage rules at all. The Sigma and API rules are not affected. |
| `disabled_rules` | Rule ids to switch off. Also accepts `GVA-ING-001` to `005` and `sigma`. |
| `rules` | Per-rule options (table above). An unknown rule or option is a `ConfigError`. |
| `format_overrides` | Object key globs mapped to a format name; skips detection for them. |
| `disabled_formats` | Formats detection never picks (they can still be forced). |
| `min_confidence` | Lowest detection confidence (0 to 1) that counts as a known format. Default 0.6. |
| `max_rows` | Most records each family relation (network, web, dns, auth, app) reads from the store. Default 2 000 000. |

These settings keep working with the rule engine: they map onto rule overrides (a `medium` and
`high` pair becomes the rule's threshold bands). New settings belong in
[`[settings.rules]`](rules.md#overrides).

## Flags

| Flag | Effect |
| --- | --- |
| `--disable-rule ID` | Switch a rule off for this run; repeatable. |
| `--rule-option ID.key=value` | Set an option for this run, e.g. `GVA-ING-021.medium=30`; repeatable. |
| `--format-map 'GLOB=FORMAT'` | Read objects whose key matches the glob as one format; repeatable. |
| `--list-rules` | Print every rule with its options and defaults, then exit. |

## What you see

"What was analysed" lists each rule family that ran, how many records it read and how many
rules fired. A family with no matching records says so, so a quiet result is never mistaken
for a clean one.
