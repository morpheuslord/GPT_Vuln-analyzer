# Detectors

All detectors run on a read-only connection to the run's DuckDB store. Each hit becomes a
deterministic finding that cites the records it matched (up to 20, with the total), a
per-principal rollup and any ATT&CK techniques.

## Sigma

Sigma rules are converted to SQL by a small pySigma backend that reads fields out of each
record's masked JSON:

* strings compare case-insensitively (`|cased` for exact case), `*` and `?` are wildcards,
  `|contains`, `|startswith`, `|endswith`, `|re` (RE2, linear time), `|cidr`, numeric
  comparisons, `|exists`, `null`, field references and keyword searches are supported;
* every literal is escaped and every field name is checked, so a rule file cannot inject SQL;
* correlation and aggregation rules are skipped, and so is any rule that fails to convert, each
  with its reason in the run's skipped checks.

Log sources map to formats as follows:

| Sigma logsource | Format |
| --- | --- |
| `product: aws`, `service: cloudtrail` | `cloudtrail` |
| `product: azure`, `service: activitylogs` | `azure_activity` |
| `product: azure`, `service: signinlogs` | `entra_signin` |
| `product: gcp`, `service: gcp.audit` | `gcp_audit` |

SigmaHQ's GCP field names (`gcp.audit.method_name`, `gcp.audit.service_name`,
`data.protoPayload.*`) are mapped to the exported Cloud Audit fields.

### Bundled rules

GVA ships 17 rules of its own (MIT, see `src/gva/data/rules/gva/README.md`):

* **AWS:** console sign-in without MFA; root account use; CloudTrail stopped, deleted or
  changed; GuardDuty detector deleted or disassociated; VPC Flow Logs deleted; KMS key disabled
  or scheduled for deletion; bucket policy, ACL or public-access block changed; access key
  created for another user; security group opened to `0.0.0.0/0`.
* **Azure:** diagnostic setting deleted; NSG rule allowing any source; Key Vault deleted.
* **Entra ID:** successful single-factor sign-in; legacy authentication client.
* **Google Cloud:** logging sink deleted; service-account key created; IAM policy granting
  `allUsers` or `allAuthenticatedUsers`.

### Adding rules

```text
gva ingest s3://trail-bucket/AWSLogs/ --sigma-dir ./sigma/rules/cloud/aws
```

Rules from SigmaHQ for the log sources above run unmodified. `--sigma-dir` is repeatable;
symbolic links and files over 1 MiB are skipped, YAML anchors are refused.

## Stateful detectors

| Rule | What it finds | Severity |
| --- | --- | --- |
| `GVA-ING-001` | A burst of access-denied errors (`AccessDenied`, `UnauthorizedOperation`, `AuthorizationFailed`, `PERMISSION_DENIED`, ...) from one principal inside five minutes. | MEDIUM from 10, HIGH from 50 |
| `GVA-ING-002` | Audit logging switched off or a log destination deleted (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `DeleteDetector`, diagnostic setting deleted, logging sink deleted). | HIGH, or MEDIUM when it was restarted within an hour |
| `GVA-ING-003` | A principal this source has never shown before. | LOW |
| `GVA-ING-004` | Activity in a region this source has never shown before. | MEDIUM |
| `GVA-ING-005` | A known principal calling a write operation for the first time (reads such as `Get*`, `List*`, `Describe*` are ignored). | LOW |
| `GVA-ING-010` | An object that looks like a decompression bomb; it was not parsed. | MEDIUM |

The first-seen checks (`003` to `005`) compare against a baseline kept per source in
`<data dir>/ingest/baseline.duckdb`. The first run for a source only builds the baseline and
says so in the skipped checks.

## What the LLM may do

During analysis the model sees the findings, the cited records' indexed columns, the rollups
and the masked record text as untrusted spans. It may call these read-only lookups, each a
fixed query with typed parameters and results capped at 50 rows and 16 KiB:
`record`, `events_for_principal`, `errors_for_principal`, `events_for_operation`,
`events_from_ip`, `principal_summary`, `operations_for_principal`.

When the model claims something the detectors did not report, GVA rechecks it where it can:
access-denied claims against the error-burst detector at half its thresholds, logging claims
against the logging-gap detector (a principal with no tamper operation at all refutes the
claim), MFA claims against the bundled no-MFA rules.
