# Google Cloud Storage

```text
gva ingest gs://BUCKET/PREFIX
```

Needs `pip install "gpt-vuln-analyzer[ingest,gcp]"`.

## Credentials

Only Application Default Credentials are used, requested with the
`devstorage.read_only` scope:

* `gcloud auth application-default login` on a workstation;
* `GOOGLE_APPLICATION_CREDENTIALS` pointing at a service-account key file;
* the attached service account on GCE, GKE or Cloud Run.

Static keys and MFA options are AWS-only and are refused for `gs://`.

## Read-only enforcement

On top of the read-only scope, the HTTP session the storage client uses refuses every method
but GET and HEAD before a request is sent.

## Least-privilege role

```text
gva ingest --print-policy gcp > gcp-ingest-role.yaml
gcloud iam roles create gvaIngestReader --project=PROJECT --file=gcp-ingest-role.yaml
```

The custom role holds `storage.objects.get`, `storage.objects.list` and `storage.buckets.get`.
Grant it on the log bucket only.

## What to point at

Log sinks to Cloud Storage write `cloudaudit.googleapis.com/activity/YYYY/MM/DD/` folders; VPC
Flow Logs exports write `compute.googleapis.com/vpc_flows/`. Both are recognised by content;
the key path only raises confidence.
