# Bundled Sigma rules

These rules are written by the GVA authors for GVA and are released under the MIT licence,
like the rest of GVA. They follow the Sigma specification, so they also run in other Sigma
tooling, but their field names are the raw field names of each log format as GVA stores them
(for example `eventName`, `userIdentity.type`, `properties.clientAppUsed`).

| Folder | Log source (`product`/`service`) | GVA format |
| --- | --- | --- |
| `aws/` | `aws`/`cloudtrail` | `cloudtrail` |
| `azure/` | `azure`/`activitylogs`, `azure`/`signinlogs` | `azure_activity`, `entra_signin` |
| `gcp/` | `gcp`/`gcp.audit` | `gcp_audit` |

Add your own rules (for example from SigmaHQ) with `gva ingest --sigma-dir DIR`. Rules for other
log sources, correlation rules and rules using modifiers the GVA backend does not support are
skipped with a reason; they never stop a run.
