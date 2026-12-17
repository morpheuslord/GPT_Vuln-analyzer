# Built-in formats

Each object is matched on its own: GVA parses the first 64 KiB with every candidate format and
scores how well the records fit (required keys, value shapes, header lines, binary magic). The
object key only raises confidence; a key alone never selects a format. Below 0.6 an object is
unknown and goes to [automapping](automapping.md) or is stored raw. `--format NAME` (repeatable)
skips detection and uses the named format.

| Name | Source | Parser | OCSF class | Checked against |
| --- | --- | --- | --- | --- |
| `cloudtrail` | AWS CloudTrail | JSON `Records` | 6003 API Activity (3002 for `ConsoleLogin`, 3001 for IAM user changes) | vendor docs and samples |
| `vpc_flow` | AWS VPC Flow Logs v2 to v5, default or custom field order | space-delimited with header | 4001 Network Activity | vendor docs and samples |
| `alb` | AWS Application Load Balancer | quoted, space-delimited | 4002 HTTP Activity | vendor docs only |
| `elb_classic` | AWS Classic Load Balancer | quoted, space-delimited | 4002 HTTP Activity | vendor docs and samples |
| `cloudfront` | AWS CloudFront standard logs | W3C, tab-delimited | 4002 HTTP Activity | vendor docs and samples |
| `s3_access` | Amazon S3 server access logs | regex | 6003 API Activity | vendor docs and samples |
| `aws_waf` | AWS WAF | JSON lines | 4002 HTTP Activity | vendor docs only |
| `route53_resolver` | Route 53 Resolver query logs | JSON lines | 4003 DNS Activity | vendor docs and samples |
| `guardduty` | GuardDuty findings export | JSON lines | 2004 Detection Finding | vendor docs and samples |
| `gcp_audit` | Cloud Audit Logs (Admin Activity, Data Access) | JSON lines | 6003 API Activity | vendor docs only |
| `gcp_vpc_flow` | GCP VPC Flow Logs | JSON lines | 4001 Network Activity | vendor docs only |
| `azure_activity` | Azure Activity Log (diagnostic export) | JSON `records` or JSON lines | 6003 API Activity | vendor docs only |
| `entra_signin` | Entra ID sign-in logs | JSON `records` or JSON lines | 3002 Authentication | vendor docs only |
| `azure_nsg_flow` | NSG flow logs v1 and v2 | flow tuples | 4001 Network Activity | vendor docs only |
| `azure_vnet_flow` | VNet flow logs | flow tuples | 4001 Network Activity | vendor docs only |
| `zeek_tsv` | Zeek `conn`, `dns`, `http` logs, TSV | Zeek header | 4001 Network Activity | vendor docs only |
| `zeek_json` | Zeek logs, JSON | JSON lines | 4001 Network Activity | vendor docs only |
| `suricata_eve` | Suricata EVE JSON | JSON lines | 4001 (alerts 2004, DNS 4003, HTTP 4002) | vendor docs only |
| `syslog` | RFC 3164 and RFC 5424 syslog, `auth.log` | regex | 0 Base Event (3002 for sshd logons) | samples |
| `web_access` | Apache and nginx combined log | regex | 4002 HTTP Activity | samples |
| `windows_json` | Windows events exported as JSON (Winlogbeat, `Get-WinEvent \| ConvertTo-Json`) | JSON lines | 0 Base Event (3002 for logons, 1007 for process creation) | vendor docs only |
| `windows_evtx` | Windows `.evtx` files | binary (needs `python-evtx`) | as `windows_json` | vendor docs only |

"Vendor docs only" means the field list and fingerprint were written from the vendor's
documentation and tested on fixtures built from it, not on real exported logs. Please report a
mismatch with a (scrubbed) sample.

## Notes per format

* **Syslog** has no year in RFC 3164 timestamps; the year of the object's last-modified time is
  used.
* **VPC Flow** `NODATA` and `SKIPDATA` lines are kept (they carry no addresses) so a quiet
  interface is not mistaken for a gap.
* **EVTX** is parsed only when the optional `python-evtx` package is installed; otherwise the
  object is reported with a warning. The XML inside is parsed with defusedxml.
* **Azure** exports are either one JSON document with a `records` list or one record per line;
  both are read.

## Your own formats

A reviewed `MappingSpec` (JSON or YAML) in a folder passed with `--spec-dir` is added to the
registry for the run. It goes through the same compiler as the built-ins, may not reuse a
built-in name, and is matched by the fields it maps. See [automapping](automapping.md) for the
spec format.
