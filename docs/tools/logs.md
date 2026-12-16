# logs

Triage of local logs (`gva scan logs ./logs`). Tier: `passive`. No extra needed. Reads a file or a folder of syslog (RFC 3164 and 5424), Zeek (TSV or JSON) and Suricata EVE JSON; a folder may mix formats, and each line is detected on its own. `.gz` files are read.

## What the deterministic layer does

1. **Parse** every line. A bad line becomes a record flagged `malformed`; counts still add up.
2. **Mine templates** for free-text syslog messages with a Drain-style tree. Numbers, IPs and ids collapse to `<*>`, so a thousand failed-login lines are one template. Labelled templates are remembered in the optional template cache (`template_cache`).
3. **Classify** templates with a keyword table (`auth_failure`, `auth_success`, `privilege`, `network`, `service_error`). Templates with no label are "unseen".
4. **Group** records into units of action by community id, Zeek uid, signature plus source, or host, split when the gap passes `window_seconds` (default 300).
5. **Suppress** known false positives (see below). A suppressed group is kept as a fact; it just produces no finding.
6. **Score** each group from counted facts only:

| Signal | Severity |
|---|---|
| IDS alert severity 1 / 2 / 3 | HIGH / MEDIUM / LOW |
| 100 or more failed logins in one window | HIGH |
| 10 to 99 failed logins | MEDIUM (borderline) |
| Successful login after 10 or more failures | HIGH |
| Privilege-related messages | MEDIUM (borderline) |
| Nothing deterministic | INFO |

Message text never changes severity. Borderline groups are the ones a model is asked to weigh.

## Known false positives

Rules live in a TOML file (`suppression_file`) on top of a small bundled set:

```toml
[[rule]]
id = "fp-nmap-internal-scanner"
reason = "Internal vulnerability scanner"
expires = 2027-06-30        # optional
[rule.match]                # all given criteria must hold for every record in the group
signature_id = 2009358      # also: signature_regex, src_cidr, program
src_cidr = "192.0.2.0/24"
```

Rules with no criteria, `.*`-style regexes, nested quantifiers or `/0` networks are rejected. A rule never hides a group with IDS severity 1 or a login success after a failure burst; the report warns instead.

## What the model sees

A small pack: exact totals, at most 40 groups and 20 templates (the rest sit behind lookups), no severities, reasons or finding text. Credentials (`password=`, `token=`, `Authorization:`, private keys) are masked before mining. Lookups: `get_group(group_id)`, `get_template_examples(template_id)` and `propose_template_label(template_id, category)`. A label must use an allowed category and fit an example; it is kept for display and never changes severity.

## Limits

`max_lines` (1,000,000), `max_line_bytes` (65,536), `max_bytes` (512 MiB) and `max_files` (1000) are bomb guards. Symlinked files and folders are skipped with a warning. When a cap is hit the report lists a skipped check and a warning.
