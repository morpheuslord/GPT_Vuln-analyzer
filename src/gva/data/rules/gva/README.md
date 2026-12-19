# The GVA rule pack

This folder holds every rule GVA ships. The `network/`, `web/`, `dns/`, `auth/` and `app/` folders
hold the 17 log triage rules (`GVA-ING-020` to `GVA-ING-061`) as GVA-native rule files (`gva: 1`),
written against the `gva` log source taxonomy. They carry the thresholds, windows and patterns the
triage rules use by default. Change them without editing a file by using the rule overrides in settings
or `--rule-option` (for example `GVA-ING-021.medium=30`).

The `sigma/` folder holds the cloud audit rules. These rules are written by the GVA authors for GVA and are released under the MIT licence,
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
