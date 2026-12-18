"""Test data written at runtime into a temporary folder. Nothing here is real: every account,
key, address and token is made up (documentation ranges, example domains, fake ids).

The data carries a few things worth finding, so the tests can check that each tool reads it:
a failed-login burst, cleartext credentials, weak hashes, a ``none``-signed JWT, a permissive
sshd config, and in the cloud logs a disabled trail, an access key made at an odd hour, a
port sweep, a role assignment and an audit sink deletion.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
from pathlib import Path

# Not a real secret; it exists to check that reports never repeat it.
FAKE_PASSWORD = "e2e-hunter2-not-real"
ACCOUNT = "111122223333"
NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)


def _iso(when: dt.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ago(minutes: int) -> dt.datetime:
    return NOW - dt.timedelta(minutes=minutes)


# ----------------------------------------------------------------------------- local files


def syslog_auth(path: Path, failures: int = 30) -> Path:
    """An auth log with a password-guessing burst followed by a root login from the same address."""
    lines = []
    start = _ago(30)
    for i in range(failures):
        ts = (start + dt.timedelta(seconds=i)).strftime("%b %d %H:%M:%S")
        lines.append(
            f"{ts} web01 sshd[{2000 + i}]: Failed password for invalid user admin "
            f"from 203.0.113.9 port {40000 + i} ssh2"
        )
    ts = (start + dt.timedelta(seconds=failures + 5)).strftime("%b %d %H:%M:%S")
    lines.append(f"{ts} web01 sshd[2100]: Accepted password for root from 203.0.113.9 port 41000 ssh2")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def sshd_config(path: Path) -> Path:
    path.write_text(
        "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n"
        "X11Forwarding yes\nCiphers aes128-cbc,3des-cbc\n",
        encoding="utf-8",
    )
    return path


def hashes_file(path: Path) -> Path:
    """Unsalted MD5, md5crypt and NTLM (all weak), as found in old dumps."""
    path.write_text(
        "5f4dcc3b5aa765d61d8327deb882cf99\n"
        "$1$abc$Yb0gT0g4Wt9GnZsFKiD7n/\n"
        "admin:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n",
        encoding="utf-8",
    )
    return path


def none_jwt() -> str:
    """An unsigned (``alg: none``) token with an expiry long past."""

    def part(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part({'sub': 'e2e-user', 'exp': 1})}."


def openapi_file(path: Path, spec: dict[str, object]) -> Path:
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def pcap_with_cleartext(path: Path) -> Path:
    """A capture of two HTTP requests on loopback, one with Basic auth, written with scapy."""
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    auth = base64.b64encode(f"admin:{FAKE_PASSWORD}".encode()).decode()
    requests = [
        f"GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ]
    packets = []
    stamp = NOW.timestamp() - 60
    for index, request in enumerate(requests):
        sport = 50000 + index
        seq = 1000
        flow = [
            IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=sport, dport=8080, flags="S", seq=seq - 1),
            IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=8080, dport=sport, flags="SA", seq=5000, ack=seq),
            IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=sport, dport=8080, flags="A", seq=seq, ack=5001),
            IP(src="127.0.0.1", dst="127.0.0.1")
            / TCP(sport=sport, dport=8080, flags="PA", seq=seq, ack=5001)
            / Raw(load=request.encode()),
        ]
        for offset, packet in enumerate(flow):
            packet.time = stamp + index + offset * 0.01
        packets.extend(flow)
    wrpcap(str(path), packets)
    return path


# ----------------------------------------------------------------------------- cloud logs


def cloudtrail(path: Path) -> Path:
    def event(name: str, source: str, minutes: int, user: str = "alice", **extra: object) -> dict[str, object]:
        record: dict[str, object] = {
            "eventVersion": "1.09",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDAE2E{user.upper()}",
                "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
                "accountId": ACCOUNT,
                "userName": user,
            },
            "eventTime": _iso(_ago(minutes)),
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.7",
            "userAgent": "aws-cli/2.15.0",
            "requestParameters": None,
            "responseElements": None,
            "requestID": f"req-{name}-{minutes}",
            "eventID": f"evt-{name}-{minutes}",
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": ACCOUNT,
        }
        record.update(extra)
        return record

    records = [
        event(
            "ConsoleLogin",
            "signin.amazonaws.com",
            50,
            eventType="AwsConsoleSignIn",
            responseElements={"ConsoleLogin": "Success"},
            additionalEventData={"MFAUsed": "No"},
        ),
        event("StopLogging", "cloudtrail.amazonaws.com", 40, user="bob", requestParameters={"name": "main-trail"}),
        event(
            "CreateAccessKey",
            "iam.amazonaws.com",
            30,
            user="bob",
            requestParameters={"userName": "svc-backup"},
            responseElements={"accessKey": {"accessKeyId": "AKIAE2EFAKEFAKEFAKE0", "status": "Active"}},
        ),
        event("DescribeInstances", "ec2.amazonaws.com", 20, readOnly=True),
    ]
    path.write_text(json.dumps({"Records": records}), encoding="utf-8")
    return path


def vpc_flow(path: Path) -> Path:
    """A port sweep from one outside address that the security group rejects, plus normal traffic."""
    header = (
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol "
        "packets bytes start end action log-status"
    )
    start = int(_ago(25).timestamp())
    lines = [header]
    for port in range(20, 60):
        lines.append(
            f"2 {ACCOUNT} eni-0e2e0e2e 203.0.113.50 10.0.1.5 51515 {port} 6 1 60 "
            f"{start + port} {start + port + 60} REJECT OK"
        )
    lines.append(f"2 {ACCOUNT} eni-0e2e0e2e 10.0.1.5 198.51.100.20 49152 443 6 10 840 {start} {start + 60} ACCEPT OK")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def alb(path: Path) -> Path:
    when = _ago(15)
    lines = []
    for i in range(12):
        stamp = (when + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        status = 403 if i % 2 else 200
        lines.append(
            f"https {stamp} app/e2e-lb/50dc6c495c0c9188 192.0.2.10:{46000 + i} 10.0.0.66:9000 0.000 0.001 0.000 "
            f'{status} {status} 34 366 "POST https://www.example.com:443/login HTTP/1.1" "curl/8.4.0" '
            "ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 "
            f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/e2e/73e2d6bc24d8a067 "
            f'"Root=1-58337281-1d84f3d73c47ec4e58577259" "www.example.com" "-" 1 {stamp} "forward" "-" "-" '
            f'"10.0.0.66:9000" "{status}" "-" "-" TID_e2e'
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def s3_access(path: Path) -> Path:
    owner = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"
    lines = []
    for i in range(6):
        stamp = (_ago(10) + dt.timedelta(seconds=i)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        lines.append(
            f"{owner} e2e-bucket [{stamp}] 192.0.2.4 arn:aws:iam::{ACCOUNT}:user/carol REQ{i:04d}E2E "
            f'REST.GET.OBJECT secret/report-{i}.pdf "GET /e2e-bucket/secret/report-{i}.pdf HTTP/1.1" 403 AccessDenied '
            f'243 - 12 - "-" "aws-cli/2.15.0" - hostid{i} SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader '
            "e2e-bucket.s3.us-east-1.amazonaws.com TLSV1.2 - -"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def azure_activity(path: Path) -> Path:
    upn = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"

    def record(operation: str, minutes: int) -> dict[str, object]:
        return {
            "time": _iso(_ago(minutes)),
            "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/RG-E2E",
            "operationName": operation,
            "category": "Administrative",
            "resultType": "Success",
            "resultSignature": "Succeeded.",
            "durationMs": "120",
            "callerIpAddress": "198.51.100.9",
            "correlationId": f"corr-{minutes}",
            "identity": {"claims": {upn: "alice@contoso.example", "name": "alice"}},
            "level": "Information",
            "location": "global",
            "properties": {"statusCode": "OK"},
        }

    records = [
        record("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", 35),
        record("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", 25),
        record("MICROSOFT.COMPUTE/VIRTUALMACHINES/READ", 15),
    ]
    path.write_text(json.dumps({"records": records}), encoding="utf-8")
    return path


def azure_nsg_flow(path: Path) -> Path:
    start = int(_ago(20).timestamp())
    denied = [f"{start + p},203.0.113.50,10.0.0.4,51515,{p},T,I,D,B,,,," for p in range(20, 50)]
    allowed = [f"{start},198.51.100.20,10.0.0.4,40000,443,T,I,A,E,10,1200,8,3400"]
    record = {
        "time": _iso(_ago(20)),
        "systemId": "sys-e2e",
        "macAddress": "000D3AF87856",
        "category": "NetworkSecurityGroupFlowEvent",
        "resourceId": "/SUBSCRIPTIONS/0000/RESOURCEGROUPS/RG-E2E/PROVIDERS/MICROSOFT.NETWORK/"
        "NETWORKSECURITYGROUPS/NSG1",
        "operationName": "NetworkSecurityGroupFlowEvents",
        "properties": {
            "Version": 2,
            "flows": [
                {"rule": "DefaultRule_DenyAllInBound", "flows": [{"mac": "000D3AF87856", "flowTuples": denied}]},
                {"rule": "UserRule_AllowWeb", "flows": [{"mac": "000D3AF87856", "flowTuples": allowed}]},
            ],
        },
    }
    path.write_text(json.dumps({"records": [record]}), encoding="utf-8")
    return path


def gcp_audit(path: Path) -> Path:
    def entry(service: str, method: str, minutes: int) -> dict[str, object]:
        stamp = _iso(_ago(minutes))
        return {
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "status": {},
                "authenticationInfo": {"principalEmail": "alice@example.com"},
                "requestMetadata": {"callerIp": "198.51.100.8", "callerSuppliedUserAgent": "gcloud/460.0.0"},
                "serviceName": service,
                "methodName": method,
                "resourceName": "projects/e2e-project",
            },
            "insertId": f"e2e-{minutes}",
            "resource": {"type": "project", "labels": {"project_id": "e2e-project", "location": "global"}},
            "timestamp": stamp,
            "severity": "NOTICE",
            "logName": "projects/e2e-project/logs/cloudaudit.googleapis.com%2Factivity",
            "receiveTimestamp": stamp,
        }

    entries = [
        entry("logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink", 30),
        entry("iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey", 20),
        entry("cloudresourcemanager.googleapis.com", "SetIamPolicy", 10),
    ]
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


def gcp_vpc_flow(path: Path) -> Path:
    entries = []
    for port in range(20, 40):
        stamp = _iso(_ago(10))
        entries.append(
            {
                "insertId": f"f{port}",
                "jsonPayload": {
                    "connection": {
                        "src_ip": "203.0.113.77",
                        "dest_ip": "10.128.0.2",
                        "src_port": 45000,
                        "dest_port": port,
                        "protocol": 6,
                    },
                    "bytes_sent": "60",
                    "packets_sent": "1",
                    "start_time": stamp,
                    "end_time": stamp,
                    "reporter": "DEST",
                },
                "logName": "projects/e2e-project/logs/compute.googleapis.com%2Fvpc_flows",
                "resource": {
                    "type": "gce_subnetwork",
                    "labels": {"project_id": "e2e-project", "location": "us-central1-a"},
                },
                "timestamp": stamp,
            }
        )
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


CLOUD_LOGS = {
    "aws/cloudtrail/111122223333_CloudTrail_us-east-1_e2e.json": cloudtrail,
    "aws/vpcflow/111122223333_vpcflowlogs_us-east-1_e2e.log": vpc_flow,
    "aws/alb/111122223333_elasticloadbalancing_us-east-1_app.e2e-lb.log": alb,
    "aws/s3/e2e-bucket-access.log": s3_access,
    "azure/insights-activity-logs/e2e.json": azure_activity,
    "azure/insights-logs-networksecuritygroupflowevent/e2e.json": azure_nsg_flow,
    "gcp/cloudaudit.googleapis.com/activity/e2e.json": gcp_audit,
    "gcp/compute.googleapis.com/vpc_flows/e2e.json": gcp_vpc_flow,
}


def cloud_logs(root: Path) -> Path:
    """Write every cloud log above under ``root`` and return it."""
    for relative, writer in CLOUD_LOGS.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        writer(target)
    return root
