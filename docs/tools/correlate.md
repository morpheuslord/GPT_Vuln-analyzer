# correlate

Safety tier: `passive`. It links findings from different tools that meet on the same host, certificate or principal. Links are deterministic joins on structured fields; a model may explain a link but can never create one.

```
gva scan correlate --run 3f2a...
gva scan correlate --findings merged.json -i rules_file=my-rules.toml
```

## Join keys

Only a finding's `subject` is read, never its title or summary, so text a target controls cannot create or steer a link. Tools that want their findings joined should write subjects in one of these forms:

| Key | Subject forms | Normalised to |
|---|---|---|
| host | `https://Host.example.com:443/path`, `host.example.com:8443`, `host.example.com.`, `[2001:db8::1]:443`, `192.0.2.10` | lower-case host name without trailing dot, or the compressed IP address. Single-label names such as `localhost` are not joined. |
| cert | `cert:<sha256>` (64 hex digits, colons allowed) | `cert:<lower-case hex>` |
| principal | `principal:<name>` | `principal:<case-folded name>` |

Findings without a rule id and model-only findings that could not be verified are skipped and counted in a warning. Duplicate findings (same fingerprint) count once.

## Rules

The shipped rules are in `src/gva/tools/scoring/correlation_rules.toml`:

| Rule | Join | Fires when |
|---|---|---|
| `TAKEOVER-X-WEB` | host | A subdomain takeover finding and a CSP or CORS finding on the same host. |
| `WEAK-TLS-SHARED-CERT` | cert | Two or more TLS findings on the same certificate. |
| `PRINCIPAL-MULTI-SOURCE` | principal | Two or more log or ingest findings about the same account. |
| `HOST-MULTI-TOOL` | host | Findings from at least two tools on one host (informational). |

`-i rules_file=PATH` replaces the shipped rules with your own file:

```toml
[[rule]]
id = "PAIR"                       # upper-case letters, digits and dashes
title = "Two CSP issues on one host"
join = "host"                     # host, cert or principal
requires = [["HTTP-CSP-*"], ["HTTP-CSP-*"]]   # one distinct finding per group; globs on rule ids
explain = "Optional text added to the link description."
min_members = 1                   # optional
min_tools = 1                     # optional
severity = "max"                  # "max" (default) or "info"
```

A bad file (TOML errors, unknown keys, a duplicate id, an unsupported join) is an input error.

## What code decides

Each link becomes one `CORR-<rule id>` finding whose subject is the join key, plus one `link_member` fact per member (the member's fingerprint, tool and rule id). Its severity is the highest member severity, or informational for `severity = "info"`. A link never raises, lowers or removes a member finding. The output is the same whatever order the findings arrive in. A link lists at most 50 members, highest severity first, with a warning when more matched; at most 20,000 findings are correlated per run.

## What the model may do

Explain why the linked findings matter together. A claim about a link on any subject that is not an existing link is refuted.

## Known gaps

The `cert` and `principal` joins need other tools to emit `cert:<sha256>` and `principal:<name>` subjects. Until they do, only host links fire.
