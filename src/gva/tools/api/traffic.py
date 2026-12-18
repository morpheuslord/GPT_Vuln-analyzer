"""Passive traffic mode: learn from a recorded HAR or JSON-lines file. Sends nothing.

Ownership is inferred from who created or listed an object, which is a guess. The literature
reports a 33.65% false-positive rate for traffic-learned ownership, so these hits carry a low
rule confidence and say so.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.tools.api.models import ReplayRecord, ReplayRequest, TrafficEntry
from gva.tools.api.oracles import OracleContext, OracleHit
from gva.tools.api.spec import SpecParser

ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{12,})$")
VERSION_SEGMENT = re.compile(r"^(v\d+(\.\d+)*|api)$", re.IGNORECASE)
AUTH_HEADERS = ("authorization", "x-api-key", "cookie")


class TrafficReader:
    """Reads recorded traffic into ``TrafficEntry`` objects and finds cross-identity access."""

    MAX_FILE_BYTES = 50_000_000
    MAX_BODY_CHARS = 256 * 1024

    def __init__(self, max_entries: int = 20_000) -> None:
        self.max_entries = max_entries
        self._labels: dict[str, str] = {}

    def read(self, path: Path) -> list[TrafficEntry]:
        """Parse a HAR 1.2 or JSON-lines file. Anything unreadable raises ``ConfigError``."""
        try:
            if path.stat().st_size > self.MAX_FILE_BYTES:
                raise ConfigError("traffic file too large")
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ConfigError(f"cannot read traffic file: {exc.__class__.__name__}") from exc
        try:
            raw = (
                self._har_entries(json.loads(text))
                if text.lstrip().startswith('{"log"') or '"log"' in text[:200]
                else self._jsonl_entries(text)
            )
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            raise ConfigError("malformed traffic file") from exc
        entries = []
        for item in raw[: self.max_entries]:
            entry = self._entry(item)
            if entry is not None:
                entries.append(entry)
        return entries

    @staticmethod
    def _har_entries(doc: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        for e in doc["log"]["entries"]:
            req, resp = e["request"], e["response"]
            content = resp.get("content") or {}
            headers = {h["name"].lower(): h["value"] for h in req.get("headers", [])}
            out.append(
                {
                    "method": req["method"],
                    "path": urlsplit(req["url"]).path,
                    "status": resp["status"],
                    "credential": next((headers[h] for h in AUTH_HEADERS if h in headers), None),
                    "body": None if content.get("encoding") else content.get("text"),
                }
            )
        return out

    @staticmethod
    def _jsonl_entries(text: str) -> list[dict[str, Any]]:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        if not rows or not all(isinstance(r, dict) for r in rows):
            raise ValueError("not json lines")
        return rows

    def _label(self, credential: str | None) -> str:
        """Stable label per credential. Only a hash is kept in memory; the credential itself is never stored."""
        if not credential:
            return "anon"
        digest = hashlib.sha256(credential.encode()).hexdigest()
        return self._labels.setdefault(digest, f"cred-{len(self._labels) + 1}")

    @staticmethod
    def _scrub(text: str, credential: str | None) -> str:
        """Remove the request's own credential from a recorded body (servers echo tokens back).

        Very short values are left alone: replacing a one-letter "token" would shred every body.
        """
        if not credential:
            return text
        token = credential.split(" ", 1)[-1]
        for secret in sorted({credential, token, json.dumps(token)[1:-1]}, key=len, reverse=True):
            if len(secret) >= 8:
                text = text.replace(secret, "[REDACTED]")
        return text

    def _entry(self, item: dict[str, Any]) -> TrafficEntry | None:
        body = item.get("body")
        if not isinstance(item.get("path"), str) or not isinstance(item.get("status"), int):
            return None
        path = item["path"]
        credential = item.get("credential") if isinstance(item.get("credential"), str) else None
        text = body if isinstance(body, str) and len(body) <= self.MAX_BODY_CHARS and "\x00" not in body else ""
        # Login, token and similar answers carry fresh credentials; their bodies are never kept.
        text = "" if SpecParser.is_credential_path(path) else self._scrub(text, credential)
        try:
            parsed = json.loads(text) if text else None
        except (ValueError, RecursionError):
            parsed = None
        if ReplayRecord.too_deep(parsed):
            parsed = None
        segments = [s for s in path.split("/") if s]
        ids = [f"{segments[i - 1] if i else ''}:{s}" for i, s in enumerate(segments) if ID_SEGMENT.match(s)]
        return TrafficEntry(
            method=str(item.get("method", "GET")).upper()[:16],
            path=path[:2048],
            status=item["status"],
            identity=self._label(credential),
            object_ids=ids,
            body_json=parsed,
            body_text=text[:8192],
        )

    @staticmethod
    def template(path: str) -> str:
        return "/" + "/".join("{id}" if ID_SEGMENT.match(s) else s for s in path.split("/") if s)

    def learn_ownership(self, entries: list[TrafficEntry]) -> dict[str, dict[str, set[str]]]:
        """resource -> identity -> IDs that identity created or listed."""
        owned: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for e in entries:
            if not 200 <= e.status < 300 or e.object_ids:
                continue
            segments = [s for s in e.path.split("/") if s and not VERSION_SEGMENT.match(s)]
            resource = segments[-1] if segments else ""
            rows = e.body_json if isinstance(e.body_json, list) else [e.body_json]
            if e.method == "POST" or e.method == "GET":
                for row in rows:
                    if isinstance(row, dict) and row.get("id") is not None:
                        owned[resource][e.identity].add(str(row["id"]))
        return owned

    def candidates(self, entries: list[TrafficEntry]) -> list[OracleHit]:
        """Identity B got a 2xx on an object that only identity A was seen creating or listing."""
        owned = self.learn_ownership(entries)
        hits, seen = [], set()
        for e in entries:
            if not e.object_ids or not 200 <= e.status < 300:
                continue
            for ref in e.object_ids:
                resource, _, oid = ref.partition(":")
                holders = {i for i, ids in owned.get(resource, {}).items() if oid in ids}
                if len(holders) != 1 or e.identity in holders or e.identity == "anon":
                    continue
                key = (e.identity, resource, oid)
                if key in seen:
                    continue
                seen.add(key)
                tmpl = self.template(e.path)
                hits.append(
                    OracleHit(
                        rule_id="GVA-API-TRAF-001",
                        op_id=f"traffic {e.method} {tmpl}",
                        subject=f"{e.method} {tmpl}",
                        title="Traffic suggests an identity reached another identity's object",
                        severity=Severity.MEDIUM,
                        owasp="API1:2023",
                        cwe="CWE-639",
                        rule_confidence=0.35,
                        ambiguous=True,
                        detail={
                            "identity": e.identity,
                            "owner": sorted(holders)[0],
                            "resource": resource,
                            "note": "ownership was learned from traffic; this rule has a high false-positive rate",
                        },
                    )
                )
        return hits

    @staticmethod
    def to_records(entries: list[TrafficEntry]) -> list[ReplayRecord]:
        """View entries as records so the data-exposure and leakage oracles can read them."""
        return [
            ReplayRecord(
                request=ReplayRequest(
                    op_id=f"traffic {e.method} {TrafficReader.template(e.path)}",
                    method=e.method,
                    path=e.path,
                    identity=e.identity,
                    oracle="traffic",
                    purpose="baseline",
                ),
                status=e.status,
                body_json=e.body_json,
                body_text=e.body_text,
                body_sha256=hashlib.sha256(e.body_text.encode()).hexdigest(),
            )
            for e in entries
        ]

    def hits(self, entries: list[TrafficEntry], ctx: OracleContext) -> list[OracleHit]:
        from gva.tools.api.oracles import DataExposureOracle, LeakageOracle

        records = self.to_records(entries)
        return [
            *self.candidates(entries),
            *LeakageOracle().evaluate(records, ctx),
            *DataExposureOracle().evaluate(records, OracleContext(None, ctx.inputs)),
        ]
