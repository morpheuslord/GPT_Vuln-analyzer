"""Shared helpers for the compiler tests: build specs, fill a small event store, run compiled SQL."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gva.core.evidence import Severity
from gva.ingest.store import EventStore, StoredRecord
from gva.rules.compiler import RuleCompiler
from gva.rules.fields import FieldCatalog
from gva.rules.model import Correlation, LogSource, Provenance, RuleFormat, RuleSpec

T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
PROVENANCE = Provenance(source_id="local", source_name="Local", license="MIT", credit="tests", format=RuleFormat.NATIVE)


def spec(
    detection: dict[str, Any] | None = None,
    logsource: LogSource | None = None,
    correlation: Correlation | None = None,
    **changes: Any,
) -> RuleSpec:
    """A valid rule; ``changes`` replace any field. Defaults to a gva web rule on the status code."""
    data: dict[str, Any] = {
        "id": f"local:{uuid.uuid4().hex[:8]}",
        "local_id": "t",
        "title": "test rule",
        "level": Severity.MEDIUM,
        "logsource": logsource or LogSource(product="gva", category="web"),
        "detection": detection or {"selection": {"code": 404}, "condition": "selection"},
        "correlation": correlation,
        "fieldmap": "gva" if logsource is None else None,
        "provenance": PROVENANCE,
    }
    data.update(changes)
    return RuleSpec(**data)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def web(
    index: int, seconds: float, src: str = "203.0.113.5", code: int = 404, path: str = "/x", **ocsf: Any
) -> StoredRecord:
    """A web request record (OCSF class 4002) the way ingest stores it."""
    view = {
        "src_endpoint": {"ip": src},
        "http_response": {"code": code},
        "http_request": {"http_method": "GET", "user_agent": "curl/8", "url": {"path": path}},
    }
    view.update(ocsf)
    return StoredRecord(
        record_id=f"W{index:05d}", object_uri="mem://web", format="web_access", class_uid=4002, time=at(seconds),
        src_ip=src, raw=json.dumps({"client": src, "path": path, "status": code}), ocsf=json.dumps(view),
    )  # fmt: skip


def flow(
    index: int, seconds: float, src: str, dst: str, port: int, action: str = "REJECT", size: int = 100
) -> StoredRecord:
    view = {
        "src_endpoint": {"ip": src},
        "dst_endpoint": {"ip": dst, "port": port},
        "action": action,
        "traffic": {"bytes": size},
    }
    return StoredRecord(
        record_id=f"N{index:05d}", object_uri="mem://flow", format="vpc_flow", class_uid=4001, time=at(seconds),
        src_ip=src, raw=json.dumps({"srcaddr": src}), ocsf=json.dumps(view),
    )  # fmt: skip


def dns(index: int, seconds: float, name: str, src: str = "10.0.0.5", rcode: str = "NOERROR") -> StoredRecord:
    view = {"src_endpoint": {"ip": src}, "query": {"hostname": name}, "rcode": rcode}
    return StoredRecord(
        record_id=f"D{index:05d}", object_uri="mem://dns", format="route53_resolver", class_uid=4003, time=at(seconds),
        src_ip=src, raw=json.dumps({"query_name": name}), ocsf=json.dumps(view),
    )  # fmt: skip


def login(index: int, seconds: float, ok: bool, ip: str = "198.51.100.7", user: str = "bob") -> StoredRecord:
    """An sshd line, the way syslog stores it (no OCSF class, text in ``line`` and ``ocsf.message``)."""
    text = f"Accepted password for {user} from {ip} port 22" if ok else f"Failed password for {user} from {ip} port 22"
    return StoredRecord(
        record_id=f"L{index:05d}", object_uri="mem://auth", format="syslog", class_uid=0, time=at(seconds),
        raw=json.dumps({"app": "sshd", "message": text}), ocsf=json.dumps({"message": text}), line=text,
    )  # fmt: skip


def cloud(index: int, seconds: float, name: str = "DeleteTrail", user: str = "alice", **raw: Any) -> StoredRecord:
    body = {"eventName": name, "userIdentity": {"type": "IAMUser", "userName": user}, **raw}
    return StoredRecord(
        record_id=f"C{index:05d}", object_uri="mem://ct", format="cloudtrail", time=at(seconds), principal=user,
        src_ip="192.0.2.9", raw=json.dumps(body), ocsf=json.dumps({"api": {"operation": name}}),
    )  # fmt: skip


class Rig:
    """A read-only event store holding ``records``, with the compiler's functions registered."""

    def __init__(self, tmp_path: Path, records: list[StoredRecord], catalog: FieldCatalog | None = None) -> None:
        path = tmp_path / f"{uuid.uuid4().hex}.duckdb"
        with EventStore(path) as writer:
            writer.add(records)
        self.store = EventStore(path, read_only=True)
        self.compiler = RuleCompiler(catalog or FieldCatalog.load())
        self.compiler.prepare(self.store)

    def run(self, rule: RuleSpec) -> list[dict[str, Any]]:
        return self.store.query(self.compiler.compile(rule).sql)

    def close(self) -> None:
        self.store.close()
