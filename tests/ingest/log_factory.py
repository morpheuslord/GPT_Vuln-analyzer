"""Realistic cloud log objects generated at test time (imported as ``log_factory``).

Each builder returns ``(key, body)`` with the object key laid out the way the cloud writes it
(``AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/...``, ``insights-logs-.../y=/m=/d=/h=``,
``cloudaudit.googleapis.com/activity/YYYY/MM/DD/...``) and the body in the vendor's own record
layout, compressed where the cloud compresses it. Values are made up: documentation address
ranges, example account numbers, no real secret.
"""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta
from typing import Any

ACCOUNT = "111122223333"
REGION = "ap-south-1"
SUBSCRIPTION = "00000000-1111-2222-3333-444444444444"
PROJECT = "demo-project"

VPC_V2_HEADER = (
    "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
)
VPC_V5_FIELDS = [
    "version", "vpc-id", "subnet-id", "instance-id", "interface-id", "account-id", "type", "srcaddr", "dstaddr",
    "srcport", "dstport", "pkt-srcaddr", "pkt-dstaddr", "protocol", "bytes", "packets", "start", "end", "action",
    "tcp-flags", "log-status", "region", "az-id", "sublocation-type", "sublocation-id", "pkt-src-aws-service",
    "pkt-dst-aws-service", "flow-direction", "traffic-path",
]  # fmt: skip


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y%m%dT%H%MZ")


def vpc_key(moment: datetime, account: str = ACCOUNT, region: str = REGION, prefix: str = "") -> str:
    day = moment.strftime("%Y/%m/%d")
    name = f"{account}_vpcflowlogs_{region}_fl-0123456789abcdef0_{stamp(moment)}_9a8b7c6d.log.gz"
    return f"{prefix}AWSLogs/{account}/vpcflowlogs/{region}/{day}/{name}"


def vpc_flow_v2(moment: datetime, flows: int = 20, reject_every: int = 0) -> bytes:
    """Default-format (version 2) flow records for one five-minute window, gzipped like AWS does."""
    start = int(moment.timestamp()) - 300
    lines = [VPC_V2_HEADER]
    for n in range(flows):
        action = "REJECT" if reject_every and n % reject_every == 0 else "ACCEPT"
        lines.append(
            f"2 {ACCOUNT} eni-0a1b2c3d4e5f60718 10.0.1.{10 + n % 200} 198.51.100.{n % 250} "
            f"{40000 + n} 443 6 {n + 3} {(n + 3) * 120} {start + n} {start + n + 60} {action} OK"
        )
    lines.append(f"2 {ACCOUNT} eni-0f9e8d7c6b5a40312 - - - - - - - {start} {start + 60} - NODATA")
    return gzip.compress(("\n".join(lines) + "\n").encode())


def vpc_flow_v5(moment: datetime, flows: int = 10) -> bytes:
    """A custom-format log carrying every v5 field, in the order the console offers them."""
    start = int(moment.timestamp()) - 300
    lines = [" ".join(VPC_V5_FIELDS)]
    for n in range(flows):
        values = [
            "5", "vpc-0abc1234def567890", "subnet-0abc1234def567890", "i-0abc1234def567890",
            "eni-0a1b2c3d4e5f60718", ACCOUNT, "IPv4", f"10.0.2.{n + 1}", "203.0.113.25", str(50000 + n), "22",
            f"10.0.2.{n + 1}", "203.0.113.25", "6", str(500 + n), str(5 + n), str(start + n), str(start + n + 30),
            "ACCEPT", "19", "OK", REGION, "aps1-az1", "-", "-", "-", "-", "egress", "1",
        ]  # fmt: skip
        lines.append(" ".join(values))
    return gzip.compress(("\n".join(lines) + "\n").encode())


def cloudtrail_key(moment: datetime) -> str:
    day = moment.strftime("%Y/%m/%d")
    return f"AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/{day}/{ACCOUNT}_CloudTrail_{REGION}_{stamp(moment)}_AbCdEf12.json.gz"


def cloudtrail(moment: datetime, events: int = 5) -> bytes:
    records: list[dict[str, Any]] = []
    for n in range(events):
        records.append(
            {
                "eventVersion": "1.09",
                "userIdentity": {
                    "type": "IAMUser",
                    "arn": f"arn:aws:iam::{ACCOUNT}:user/dev{n % 2}",
                    "accountId": ACCOUNT,
                    "userName": f"dev{n % 2}",
                },
                "eventTime": (moment - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": "ec2.amazonaws.com",
                "eventName": "DescribeInstances",
                "awsRegion": REGION,
                "sourceIPAddress": "198.51.100.7",
                "userAgent": "aws-cli/2.15.0",
                "eventID": f"00000000-0000-0000-0000-{n:012d}",
                "eventType": "AwsApiCall",
                "recipientAccountId": ACCOUNT,
            }
        )
    return gzip.compress(json.dumps({"Records": records}).encode())


def s3_access_key(moment: datetime) -> str:
    return f"s3-access/{moment:%Y-%m-%d-%H-%M-%S}-0A1B2C3D4E5F6A7B"


def s3_access(moment: datetime, lines: int = 4) -> bytes:
    when = moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
    owner = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"
    out = []
    for n in range(lines):
        out.append(
            f"{owner} demo-bucket [{when}] 192.0.2.{n + 3} {owner} 3E57427F3EXAMPLE{n} REST.GET.OBJECT "
            f'reports/q{n}.csv "GET /demo-bucket/reports/q{n}.csv HTTP/1.1" 200 - 113 113 7 6 "-" '
            f'"aws-cli/2.15.0" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3= SigV4 '
            f"ECDHE-RSA-AES128-GCM-SHA256 AuthHeader demo-bucket.s3.{REGION}.amazonaws.com TLSv1.2 - -"
        )
    return ("\n".join(out) + "\n").encode()


def alb_key(moment: datetime) -> str:
    day = moment.strftime("%Y/%m/%d")
    name = f"{ACCOUNT}_elasticloadbalancing_{REGION}_app.demo-alb.50dc6c495c0c9188_{stamp(moment)}_192.0.2.10_2soosksi"
    return f"AWSLogs/{ACCOUNT}/elasticloadbalancing/{REGION}/{day}/{name}.log.gz"


def alb(moment: datetime, lines: int = 4) -> bytes:
    out = []
    for n in range(lines):
        when = (moment - timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S.123456Z")
        out.append(
            f"https {when} app/demo-alb/50dc6c495c0c9188 192.0.2.{n + 10}:46532 10.0.0.66:443 0.000 0.012 0.000 "
            f'200 200 34 366 "GET https://www.example.com:443/app/{n} HTTP/1.1" "curl/8.5.0" '
            f"ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 "
            f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/demo/73e2d6bc24d8a067 "
            f'"Root=1-58337281-1d84f3d73c47ec4e58577259" "www.example.com" '
            f'"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/12345678-1234-1234-1234-123456789012" 1 {when} '
            f'"forward" "-" "-" "10.0.0.66:443" "200" "-" "-" TID_1234abcd'
        )
    return gzip.compress(("\n".join(out) + "\n").encode())


def azure_partition(moment: datetime) -> str:
    return f"y={moment:%Y}/m={moment:%m}/d={moment:%d}/h={moment:%H}/m=00"


def azure_activity_key(moment: datetime) -> str:
    return f"insights-activity-logs/resourceId=/SUBSCRIPTIONS/{SUBSCRIPTION}/{azure_partition(moment)}/PT1H.json"


def azure_activity(moment: datetime, events: int = 3) -> bytes:
    """Activity log records as the storage export writes them: one JSON object per line."""
    lines = []
    for n in range(events):
        lines.append(
            json.dumps(
                {
                    "time": (moment - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
                    "resourceId": f"/SUBSCRIPTIONS/{SUBSCRIPTION}/RESOURCEGROUPS/RG-DEMO/PROVIDERS/"
                    f"MICROSOFT.COMPUTE/VIRTUALMACHINES/VM{n}",
                    "operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/READ",
                    "category": "Administrative",
                    "resultType": "Success",
                    "resultSignature": "Succeeded.",
                    "callerIpAddress": "203.0.113.40",
                    "correlationId": f"corr-{n}",
                    "identity": {
                        "claims": {
                            "name": "Dev User",
                            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "dev@example.com",
                        }
                    },
                    "level": "Information",
                    "location": "global",
                    "properties": {"statusCode": "OK"},
                }
            )
        )
    return ("\n".join(lines) + "\n").encode()


def nsg_flow_key(moment: datetime) -> str:
    resource = (
        f"resourceId=/SUBSCRIPTIONS/{SUBSCRIPTION}/RESOURCEGROUPS/RG-DEMO/PROVIDERS/MICROSOFT.NETWORK/"
        "NETWORKSECURITYGROUPS/NSG-DEMO"
    )
    return (
        f"insights-logs-networksecuritygroupflowevent/{resource}/{azure_partition(moment)}/"
        "macAddress=000D3AF87856/PT1H.json"
    )


def nsg_flow_v2(moment: datetime, tuples: int = 4) -> bytes:
    epoch = int(moment.timestamp())
    flow_tuples = [
        f"{epoch + n},94.102.49.{n + 1},10.5.16.4,{28746 + n},443,T,I,{'D' if n % 2 else 'A'},B,,,,"
        for n in range(tuples)
    ]
    record = {
        "time": moment.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "systemId": "a0fca5ce-022c-47b1-9735-89943b42f2fa",
        "macAddress": "000D3AF87856",
        "category": "NetworkSecurityGroupFlowEvent",
        "resourceId": f"/SUBSCRIPTIONS/{SUBSCRIPTION}/RESOURCEGROUPS/RG-DEMO/PROVIDERS/MICROSOFT.NETWORK/"
        "NETWORKSECURITYGROUPS/NSG-DEMO",
        "operationName": "NetworkSecurityGroupFlowEvents",
        "properties": {
            "Version": 2,
            "flows": [
                {"rule": "DefaultRule_DenyAllInBound", "flows": [{"mac": "000D3AF87856", "flowTuples": flow_tuples}]}
            ],
        },
    }
    return json.dumps({"records": [record]}).encode()


def gcp_key(log: str, moment: datetime) -> str:
    """Cloud Logging's storage sink: ``<log id>/YYYY/MM/DD/HH:00:00_HH:59:59_S0.json``."""
    return f"{log}/{moment:%Y/%m/%d}/{moment:%H}:00:00_{moment:%H}:59:59_S0.json"


def gcp_audit(moment: datetime, events: int = 3) -> bytes:
    lines = []
    for n in range(events):
        lines.append(
            json.dumps(
                {
                    "insertId": f"abc{n}",
                    "logName": f"projects/{PROJECT}/logs/cloudaudit.googleapis.com%2Factivity",
                    "protoPayload": {
                        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                        "authenticationInfo": {"principalEmail": "dev@example.com"},
                        "methodName": "v1.compute.instances.get",
                        "requestMetadata": {"callerIp": "203.0.113.50", "callerSuppliedUserAgent": "gcloud/460.0.0"},
                        "resourceName": f"projects/{PROJECT}/zones/asia-south1-a/instances/vm{n}",
                        "serviceName": "compute.googleapis.com",
                        "status": {},
                    },
                    "receiveTimestamp": moment.strftime("%Y-%m-%dT%H:%M:%S.000000Z"),
                    "resource": {"labels": {"project_id": PROJECT, "location": "asia-south1"}, "type": "gce_instance"},
                    "severity": "NOTICE",
                    "timestamp": (moment - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S.000000Z"),
                }
            )
        )
    return ("\n".join(lines) + "\n").encode()


def gcp_vpc_flow(moment: datetime, flows: int = 3) -> bytes:
    lines = []
    for n in range(flows):
        when = (moment - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        lines.append(
            json.dumps(
                {
                    "insertId": f"flow{n}",
                    "jsonPayload": {
                        "bytes_sent": str(1000 + n),
                        "connection": {
                            "dest_ip": "10.128.0.5",
                            "dest_port": 443,
                            "protocol": 6,
                            "src_ip": f"203.0.113.{n + 1}",
                            "src_port": 51000 + n,
                        },
                        "end_time": when,
                        "packets_sent": str(4 + n),
                        "reporter": "DEST",
                        "start_time": when,
                    },
                    "logName": f"projects/{PROJECT}/logs/compute.googleapis.com%2Fvpc_flows",
                    "resource": {
                        "labels": {"project_id": PROJECT, "location": "asia-south1-a"},
                        "type": "gce_subnetwork",
                    },
                    "timestamp": when,
                }
            )
        )
    return ("\n".join(lines) + "\n").encode()


def now_utc() -> datetime:
    return datetime.now(UTC).replace(second=0, microsecond=0)
