# AWS (S3)

```text
gva ingest s3://BUCKET/PREFIX [--profile NAME] [--region R] [--role-arn ARN]
           [--mfa-serial ARN] [--mfa-token CODE] [--external-id ID] [--static-keys]
```

Needs `pip install "gpt-vuln-analyzer[ingest,aws]"`.

## Credentials

GVA uses boto3's own credential chain and adds nothing that writes to disk:

* **Profiles** from `~/.aws/config` and `~/.aws/credentials` (`--profile`).
* **IAM Identity Center (SSO)** profiles. Run `aws sso login --profile NAME` first; an expired
  token is reported as a configuration error that says so.
* **Assume-role** profiles (`role_arn` + `source_profile`) or `--role-arn` on the command line,
  with `--external-id` when the role needs one.
* **Environment variables** and instance or task roles.
* **Static keys** only with `--static-keys`: GVA asks for the key ID and secret at a masked
  prompt. Keys are never accepted as command-line values.

## MFA

boto3 normally answers an `mfa_serial` profile by reading the code from stdin, which hangs an
unattended run and cannot work from the web UI. GVA makes the `AssumeRole` (or
`GetSessionToken`) call itself and takes the code from:

* the CLI: `--mfa-token CODE`, or better `GVA_MFA_TOKEN=CODE gva ingest ...`;
* an interactive terminal: a masked prompt, when no code was given;
* the API and workflows: the `mfa_token` input field.

A run that needs a code, has none and cannot prompt (no terminal) stops at once with exit
code 2 instead of hanging. The code and the temporary keys stay in memory only.

## Preflight

Before listing, GVA calls `sts:GetCallerIdentity` and prints `Reading as <arn>`, so you can see
which identity reads the bucket before anything is read.

## Read-only enforcement

Every session GVA builds carries a hook on the first event of every API call that refuses any
operation outside an allowlist (listing, getting and heading objects, the bucket location, the
caller identity and the STS calls needed for MFA). A write or delete call fails inside the
process; it never reaches AWS.

## Least-privilege policy

```text
gva ingest --print-policy aws
```

prints an IAM policy with four statements: `s3:ListBucket` limited by `s3:prefix` to your log
prefix, `s3:GetObject` on that prefix, `s3:GetBucketLocation`, and `kms:Decrypt` on the trail's
KMS key only when called through S3 (`kms:ViaService`). Replace the `<BUCKET>`, `<PREFIX>`,
`<REGION>` and `<TRAIL_KMS_KEY_ARN>` placeholders. Drop the KMS statement when the trail is not
encrypted with a customer key.

## Key layout

CloudTrail and VPC Flow Logs keys contain the date
(`AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/`). With `--since`, GVA lists only the day
prefixes in the window. Point the URI at `AWSLogs/<account>/CloudTrail/` (or one region below
it) for the fastest listing.
