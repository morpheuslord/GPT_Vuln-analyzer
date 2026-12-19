# Log ingest

`gva ingest` reads logs from a local folder or a cloud bucket, maps every record to OCSF 1.1.0,
stores the records in a DuckDB file for the run, and runs deterministic detections over them:
a rule engine that runs the bundled GVA rules, upstream rule sources and your own rules, plus a few stateful checks. The LLM sees masked, quarantined
evidence afterwards; it confirms or disputes what the detectors found and never decides what
was detected.

```text
gva ingest ./logs
gva ingest s3://trail-bucket/AWSLogs/111122223333/CloudTrail/ --profile audit --since 24h
gva ingest gs://audit-export/cloudaudit.googleapis.com/ --since 7d -o sarif
gva ingest az://myaccount/insights-activity-logs/ --fail-on high
```

## How a run works

1. **Source.** The URI picks the source: a path or `file://` is a local folder, `s3://`,
   `gs://` and `az://account/container/prefix` are cloud buckets. The source checks who it is
   running as and prints it first (`Reading as arn:aws:sts::...`).
2. **Listing.** Keys are listed in order, after `--cursor` if given. Bucket layouts with dates
   in their keys (CloudTrail, VPC Flow, Azure `y=/m=/d=`) are listed only for the days that
   `--since` covers.
3. **Reading.** Every object is read under one byte budget (`--max-objects`, `--max-bytes`).
   Compression is recognised by magic bytes (gzip, bzip2, xz), each object has a decompressed
   cap, and an object that expands too far is reported as a decompression bomb
   (`GVA-ING-010`) and not parsed.
4. **Format.** Each object is matched against 25 built-in formats by its key and its first
   64 KiB. An object no format matches can be automapped by an LLM (see
   [automapping](automapping.md)) or is stored as raw lines.
5. **Mapping.** Records are parsed, secrets are masked (access keys, tokens, passwords,
   private keys) and the record is mapped to OCSF. Raw text is kept only in masked form.
6. **Detection.** The [rule engine](rules.md) and the stateful detectors run on a read-only
   connection to the run's store. It uses the rules that are installed and never downloads on its
   own; see [rule sources](rule-sources.md). See also [detectors](detectors.md) and
   [log triage](log-triage.md).
7. **Findings.** Each hit becomes a deterministic finding citing its records; the usual
   `gva scan` reporting, diffing and `--fail-on` gating follow.

## Safety model

* **Read-only, enforced in code.** Each cloud source can only list and read. The AWS session
  carries a hook that refuses every operation outside a small allowlist before a request is
  built; the GCS and Azure clients refuse any HTTP method but GET and HEAD. The
  least-privilege policies from `gva ingest --print-policy aws|gcp|azure` are the second line.
* **Secrets stay out.** Credentials come from each cloud's own SDK chain and are never written
  by GVA. An MFA code (`--mfa-token`, `GVA_MFA_TOKEN`, or the API/workflow input field
  `mfa_token`) and keys typed at `--static-keys` live only in memory, as `SecretStr`, and are
  never logged, stored or sent to a model.
* **Log content is hostile.** Records are parsed with size and depth limits, XML through
  defusedxml, regular expressions are checked for catastrophic backtracking, Sigma values are
  escaped, and record text reaches a model only as quarantined, untrusted spans.
* **The LLM has no write path.** During analysis it may call a few fixed, parameterised,
  read-only queries over the run's store. There is no free-form SQL.

## Resuming

Every run reports `next_cursor`: the last key that was read completely. Pass it back with
`--cursor` (workflows do this for you) to read only newer objects. The cursor stops before an
object that failed to read, was cut by the byte budget or lies after `--until`, so the next run
reads it again.

## Where things are kept

| What | Where |
| --- | --- |
| Run stores | `<data dir>/ingest/runs/run-<id>.duckdb` (0600; the newest 10 are kept) |
| First-seen baseline | `<data dir>/ingest/baseline.duckdb` |
| Accepted automapping specs | `<data dir>/ingest/specs/` |
| Installed rule sources and the rules log | `<data dir>/rules/` |

## More

* [AWS](aws.md), [Google Cloud](gcp.md), [Azure](azure.md), [Local folders](local.md)
* [Formats](formats.md), [Automapping](automapping.md), [Detectors](detectors.md)
* [Log triage](log-triage.md), [Rule engine](rules.md), [Rule sources](rule-sources.md), [Rule credits](rule-credits.md)

Install the extra for the stores and Sigma, plus the cloud you need:
`pip install "gpt-vuln-analyzer[ingest,aws]"` (or `gcp`, `azure`).
