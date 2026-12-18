# Azure Blob Storage

```text
gva ingest az://ACCOUNT/CONTAINER/PREFIX
```

Needs `pip install "gpt-vuln-analyzer[ingest,azure]"`.

## Credentials

`DefaultAzureCredential` is used: environment variables for a service principal, workload
identity, managed identity, the Azure CLI (`az login`) and the other sources it tries in order.
Account keys, SAS tokens and connection strings are not accepted, so none can end up in a
command line or a log.

## Read-only enforcement

The container client gets one extra pipeline policy that refuses every HTTP method except GET
and HEAD before the request reaches the network.

## Least-privilege role

```text
gva ingest --print-policy azure > azure-ingest-role.json
az role definition create --role-definition azure-ingest-role.json
```

The custom role allows `.../blobServices/containers/read` and the data action
`.../blobServices/containers/blobs/read`, nothing else. Fill in the `AssignableScopes`
placeholders and assign it on the storage account that receives the diagnostic logs.

## What to point at

Diagnostic settings write one container per category, for example
`insights-activity-logs`, `insights-logs-signinlogs`,
`insights-logs-networksecuritygroupflowevent` and `insights-logs-flowlogflowevent`, with
`y=YYYY/m=MM/d=DD/` in the blob names. With `--since`, only the day prefixes in the window are
listed.
