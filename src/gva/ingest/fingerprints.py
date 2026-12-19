"""Recognise which log format an object holds, without any model.

Each built-in format has a ``FormatFingerprint``: the keys its records always carry, values
that only it uses, header lines, a typical object key layout, or a binary magic number.
``FormatRegistry.detect`` parses the first 64 KiB of an object with every candidate format's
own parser and scores the result, so a CloudTrail-looking key holding VPC Flow data is still
read as VPC Flow. Anything that scores below the threshold is "unknown" and goes to the
automapper (or is stored raw).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from gva.errors import ConfigError
from gva.ingest.formats import BUILTIN_SPECS
from gva.ingest.mapping import CompiledMapping, MappingSpec, PatternChecker, SpecCompiler, flatten, lookup
from gva.ingest.parsers import ParsedRecord
from gva.ingest.reader import DecodedObject

__all__ = ["BUILTIN_FINGERPRINTS", "Detection", "FormatFingerprint", "FormatRegistry", "FormatScore", "Sample"]

HEAD_BYTES = 64 * 1024
SAMPLE_RECORDS = 50


class Sample(BaseModel):
    """The start of one object: what detection looks at."""

    model_config = ConfigDict(frozen=True)

    key: str
    head: str = ""
    binary_magic: bytes = b""

    @classmethod
    def from_decoded(cls, decoded: DecodedObject) -> Sample:
        return cls(
            key=decoded.ref.key,
            head=(decoded.text or "")[:HEAD_BYTES],
            binary_magic=(decoded.binary or b"")[:16],
        )


class FormatScore(BaseModel):
    name: str
    confidence: float = Field(ge=0, le=1)
    reasons: list[str] = Field(default_factory=list)


class FormatFingerprint(BaseModel):
    """What one format's objects look like.

    ``required_keys`` lists alternatives: a record passes when it has every key of at least one
    alternative. ``type_values`` and ``value_patterns`` only judge records that carry the field.
    A condition that is defined but not met rules the format out; one that is met adds points.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    key_patterns: list[str] = Field(default_factory=list)
    header_patterns: list[str] = Field(default_factory=list)
    required_keys: list[list[str]] = Field(default_factory=list)
    type_values: dict[str, list[str]] = Field(default_factory=dict)
    value_patterns: dict[str, str] = Field(default_factory=dict)
    binary_magic: bytes | None = None

    PASS_RATE: ClassVar[float] = 0.8
    # Points out of 100. Parsing and key checks dominate; the object key only nudges.
    PARSE: ClassVar[int] = 40
    KEYS: ClassVar[int] = 40
    VALUES: ClassVar[int] = 10
    HEADER: ClassVar[int] = 10
    KEY_PATH: ClassVar[int] = 20

    def score(self, sample: Sample, records: list[ParsedRecord] | None = None, parse_errors: int = 0) -> FormatScore:
        """Score ``sample``. ``records`` are the head parsed with this format's own parser."""
        reasons: list[str] = []
        if self.binary_magic is not None:
            if sample.binary_magic.startswith(self.binary_magic):
                return FormatScore(name=self.name, confidence=1.0, reasons=["binary magic matches"])
            return FormatScore(name=self.name, confidence=0.0, reasons=["binary magic differs"])
        records = records or []
        if not records:
            return FormatScore(name=self.name, confidence=0.0, reasons=["no records parse"])
        points = round(self.PARSE * len(records) / (len(records) + parse_errors))
        reasons.append(f"{len(records)} records parse, {parse_errors} errors")
        checks = (self._header(sample), self._required(records), self._types(records), self._patterns(records))
        for gained, reason in checks:
            if gained is None:
                return FormatScore(name=self.name, confidence=0.0, reasons=[*reasons, reason])
            if gained:
                points += gained
                reasons.append(reason)
        if any(re.search(pattern, sample.key) for pattern in self.key_patterns):
            points += self.KEY_PATH
            reasons.append("object key matches the usual layout")
        return FormatScore(name=self.name, confidence=min(points, 100) / 100, reasons=reasons)

    def _header(self, sample: Sample) -> tuple[int | None, str]:
        if not self.header_patterns:
            return 0, ""
        head = sample.head[:4096]
        if all(re.search(pattern, head, re.MULTILINE) for pattern in self.header_patterns):
            return self.HEADER, "header lines match"
        return None, "header lines differ"

    def _required(self, records: list[ParsedRecord]) -> tuple[int | None, str]:
        if not self.required_keys:
            return 0, ""
        passing = sum(
            1
            for record in records
            if any(all(lookup(record.fields, key) is not None for key in option) for option in self.required_keys)
        )
        if passing / len(records) >= self.PASS_RATE:
            return self.KEYS, "required keys present"
        return None, "required keys missing"

    def _types(self, records: list[ParsedRecord]) -> tuple[int | None, str]:
        return self._judge(records, {k: (lambda text, v=v: text in v) for k, v in self.type_values.items()}, "values")

    def _patterns(self, records: list[ParsedRecord]) -> tuple[int | None, str]:
        tests = {k: (lambda text, p=re.compile(p): p.search(text) is not None) for k, p in self.value_patterns.items()}
        return self._judge(records, tests, "value patterns")

    def _judge(self, records: list[ParsedRecord], tests: dict[str, Any], what: str) -> tuple[int | None, str]:
        if not tests:
            return 0, ""
        for key, test in tests.items():
            values = [lookup(record.fields, key) for record in records]
            present = [str(value)[:1024] for value in values if value is not None]
            if not present:
                continue
            if sum(1 for text in present if test(text)) / len(present) < self.PASS_RATE:
                return None, f"{what} of {key!r} differ"
        return self.VALUES, f"{what} match"

    @classmethod
    def for_spec(cls, spec: MappingSpec) -> FormatFingerprint:
        """A plain fingerprint for a user or generated spec: the fields it maps must be there."""
        time_sources = [rule.source for rule in spec.fields if rule.target == "time"]
        others = [rule.source for rule in spec.fields if rule.target != "time"][:3]
        required = [[source, *others] for source in time_sources] or ([others] if others else [])
        return cls(name=spec.name, required_keys=required)


_ISO = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}"
_IP_PORT = r"^(?:\[[0-9A-Fa-f:]{2,45}\]|[0-9.]{7,15}):\d{1,5}$"
_SIGNIN = ["SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs"]
_ACTIVITY = [
    "Administrative", "ServiceHealth", "ResourceHealth", "Alert", "Autoscale", "Recommendation", "Security", "Policy",
]  # fmt: skip

BUILTIN_FINGERPRINTS: tuple[FormatFingerprint, ...] = (
    FormatFingerprint(
        name="cloudtrail",
        key_patterns=[r"/CloudTrail/"],
        required_keys=[["eventTime", "eventName", "eventSource"]],
    ),
    FormatFingerprint(
        name="vpc_flow",
        key_patterns=[r"/vpcflowlogs/"],
        # NODATA and SKIPDATA lines carry no addresses ("-"), so a quiet interface still counts.
        required_keys=[["srcaddr", "dstaddr"], ["pkt-srcaddr", "pkt-dstaddr"], ["log-status", "start", "end"]],
        value_patterns={"log-status": r"^(?:OK|NODATA|SKIPDATA)$", "action": r"^(?:ACCEPT|REJECT)$"},
    ),
    FormatFingerprint(
        name="alb",
        key_patterns=[r"/elasticloadbalancing/.*_app\."],
        required_keys=[["type", "time", "elb", "request"]],
        type_values={"type": ["http", "https", "h2", "grpcs", "ws", "wss"]},
        value_patterns={"time": _ISO},
    ),
    FormatFingerprint(
        name="elb_classic",
        key_patterns=[r"/elasticloadbalancing/"],
        required_keys=[["time", "elb", "client:port", "request"]],
        value_patterns={"time": _ISO, "client:port": _IP_PORT},
    ),
    FormatFingerprint(
        name="cloudfront",
        key_patterns=[r"\.\d{4}-\d{2}-\d{2}-\d{2}\.[0-9a-f]{8}"],
        header_patterns=[r"^#Fields:.*\bx-edge-location\b"],
        required_keys=[["x-edge-location", "c-ip"]],
    ),
    FormatFingerprint(
        name="s3_access",
        required_keys=[["bucket", "time", "operation", "request_id"]],
        value_patterns={"operation": r"^(?:REST|SOAP|WEBSITE|BATCH|S3)\."},
    ),
    FormatFingerprint(
        name="aws_waf",
        key_patterns=[r"aws-waf-logs"],
        required_keys=[["timestamp", "webaclId", "action", "httpRequest.clientIp"]],
    ),
    FormatFingerprint(
        name="route53_resolver",
        key_patterns=[r"/vpcdnsquerylogs/"],
        required_keys=[["query_timestamp", "query_name", "srcaddr"]],
    ),
    FormatFingerprint(
        name="guardduty",
        key_patterns=[r"GuardDuty"],
        required_keys=[["schemaVersion", "type", "severity", "accountId", "service.serviceName"]],
    ),
    FormatFingerprint(
        name="gcp_audit",
        key_patterns=[r"cloudaudit\.googleapis\.com"],
        required_keys=[["protoPayload.methodName", "logName"]],
        type_values={"protoPayload.@type": ["type.googleapis.com/google.cloud.audit.AuditLog"]},
    ),
    FormatFingerprint(
        name="gcp_vpc_flow",
        key_patterns=[r"vpc_flows"],
        required_keys=[["jsonPayload.connection.src_ip", "jsonPayload.connection.dest_ip"]],
    ),
    FormatFingerprint(
        name="azure_activity",
        key_patterns=[r"(?i)insights-activity-logs"],
        required_keys=[["time", "operationName", "resourceId", "category"]],
        type_values={"category": _ACTIVITY},
    ),
    FormatFingerprint(
        name="entra_signin",
        key_patterns=[r"(?i)insights-logs-[a-z]*signinlogs"],
        required_keys=[["time", "category", "properties"]],
        type_values={"category": _SIGNIN},
    ),
    FormatFingerprint(
        name="azure_nsg_flow",
        key_patterns=[r"(?i)insights-logs-networksecuritygroupflowevent"],
        required_keys=[["start_time", "src_ip", "dst_ip"]],
        type_values={"flow_kind": ["nsg"]},
    ),
    FormatFingerprint(
        name="azure_vnet_flow",
        key_patterns=[r"(?i)insights-logs-flowlogflowevent"],
        required_keys=[["start_time", "src_ip", "dst_ip"]],
        type_values={"flow_kind": ["vnet"]},
    ),
    FormatFingerprint(
        name="zeek_tsv",
        key_patterns=[r"(?:^|/)(?:conn|dns|http)[.\w-]*\.log"],
        header_patterns=[r"^#separator ", r"^#fields\t"],
        required_keys=[["ts", "uid"]],
    ),
    FormatFingerprint(
        name="zeek_json",
        key_patterns=[r"(?:^|/)(?:conn|dns|http)[.\w-]*\.(?:log|json)"],
        required_keys=[["ts", "uid", "id.orig_h"]],
    ),
    FormatFingerprint(
        name="suricata_eve",
        key_patterns=[r"eve[.\w-]*\.json"],
        required_keys=[["timestamp", "event_type", "src_ip"], ["timestamp", "event_type", "flow_id"]],
    ),
    FormatFingerprint(
        name="syslog",
        key_patterns=[r"(?:syslog|messages|auth\.log|secure)"],
        required_keys=[["timestamp", "host", "app"]],
    ),
    FormatFingerprint(
        name="web_access",
        key_patterns=[r"access[._-]?log"],
        required_keys=[["client", "time", "method", "status"]],
    ),
    FormatFingerprint(
        name="windows_json",
        required_keys=[["EventID", "Channel"], ["EventID", "LogName"], ["Id", "LogName"], ["event_id", "Channel"]],
    ),
    FormatFingerprint(name="windows_evtx", binary_magic=b"ElfFile\x00"),
    FormatFingerprint(
        name="firewall_kv",
        required_keys=[["src", "dst", "proto", "in_if"]],
        value_patterns={"src": r"^[0-9A-Fa-f.:]{2,45}$"},
    ),
    FormatFingerprint(
        name="web_error",
        key_patterns=[r"(?i)error[._-]?log"],
        required_keys=[["ntime", "nlevel"], ["atime", "alevel"]],
    ),
    FormatFingerprint(
        name="json_app",
        required_keys=[[t, m] for t in ("@timestamp", "timestamp", "time", "ts") for m in ("message", "msg", "log")],
    ),
)


@dataclass(frozen=True)
class Detection:
    """The detected spec (None when unknown), how sure detection is and why."""

    spec: MappingSpec | None
    confidence: float
    reasons: list[str] = field(default_factory=list)
    structural_key: str = ""


class FormatRegistry:
    """Built-in, cached and user specs, each with a fingerprint, plus detection over them."""

    def __init__(self, fingerprints: list[FormatFingerprint], specs: list[MappingSpec]) -> None:
        self._compiler = SpecCompiler()
        self._specs: dict[str, MappingSpec] = {}
        self._compiled: dict[str, CompiledMapping] = {}
        self._fingerprints: dict[str, FormatFingerprint] = {}
        self._structures: dict[str, str] = {}
        for spec in specs:
            self._install(spec)
        for fingerprint in fingerprints:
            if fingerprint.name not in self._specs:
                raise ConfigError(f"fingerprint {fingerprint.name!r} has no spec")
            self._fingerprints[fingerprint.name] = self._checked(fingerprint)

    @classmethod
    def default(cls) -> FormatRegistry:
        return cls(list(BUILTIN_FINGERPRINTS), list(BUILTIN_SPECS))

    def names(self) -> list[str]:
        return sorted(self._specs)

    def spec(self, name: str) -> MappingSpec:
        try:
            return self._specs[name]
        except KeyError:
            raise ConfigError(f"unknown log format {name!r}; known: {', '.join(self.names())}") from None

    def compiled(self, name: str) -> CompiledMapping:
        self.spec(name)
        return self._compiled[name]

    def add(
        self, spec: MappingSpec, fingerprint: FormatFingerprint | None = None, structural_key: str | None = None
    ) -> CompiledMapping:
        """Register a cached or user spec. It may not take a built-in format's name."""
        existing = self._specs.get(spec.name)
        if existing is not None and existing.origin == "builtin":
            raise ConfigError(f"spec name {spec.name!r} is a built-in format")
        compiled = self._install(spec)
        self._fingerprints[spec.name] = self._checked(fingerprint or FormatFingerprint.for_spec(spec))
        if structural_key:
            self._structures[structural_key] = spec.name
        return compiled

    def detect(self, sample: Sample, threshold: float = 0.6, only: list[str] | None = None) -> Detection:
        """The best-scoring format at or above ``threshold``; ``spec`` is None otherwise.

        ``only`` limits detection to these format names (the user forced a format).
        """
        structure = self.structural_key(sample)
        if not sample.head.strip() and not sample.binary_magic:
            return Detection(None, 0.0, ["the object is empty"], structure)
        allowed = set(only) if only is not None else None
        parsed: dict[str, tuple[list[ParsedRecord], int]] = {}
        best: FormatScore | None = None
        for name, fingerprint in self._fingerprints.items():
            if allowed is not None and name not in allowed:
                continue
            records, errors = self._head_records(name, sample, parsed)
            result = fingerprint.score(sample, records, errors)
            if result.confidence <= 0:
                continue
            if best is None or self._better(result, best):
                best = result
        if best is not None and best.confidence >= threshold:
            return Detection(self._specs[best.name], best.confidence, best.reasons, structure)
        known = self._structures.get(structure)
        if known is not None and (allowed is None or known in allowed):
            return Detection(self._specs[known], 0.9, ["same structure as a cached spec"], structure)
        reasons = best.reasons if best is not None else ["no known format matched"]
        return Detection(None, best.confidence if best else 0.0, reasons, structure)

    def _better(self, result: FormatScore, best: FormatScore) -> bool:
        if result.confidence != best.confidence:
            return result.confidence > best.confidence
        # On a tie a built-in wins over a cached or user spec.
        return self._specs[result.name].origin == "builtin" and self._specs[best.name].origin != "builtin"

    def _head_records(
        self, name: str, sample: Sample, cache: dict[str, tuple[list[ParsedRecord], int]]
    ) -> tuple[list[ParsedRecord], int]:
        spec = self._specs[name]
        if spec.parser.kind == "evtx":
            return [], 0
        # Specs from models and users parse with shorter lines, so they get their own cache entry.
        key = f"{spec.origin == 'builtin'}:{spec.parser.model_dump_json()}"
        if key not in cache:
            parser = self._compiled[name].parser()
            records: list[ParsedRecord] = []
            for record in parser.parse(sample.head):
                records.append(record)
                if len(records) >= SAMPLE_RECORDS:
                    break
            cache[key] = (records, parser.errors)
        return cache[key]

    def _install(self, spec: MappingSpec) -> CompiledMapping:
        compiled = self._compiler.compile(spec)
        self._specs[spec.name] = spec
        self._compiled[spec.name] = compiled
        return compiled

    @staticmethod
    def _checked(fingerprint: FormatFingerprint) -> FormatFingerprint:
        checker = PatternChecker()
        for pattern in [*fingerprint.key_patterns, *fingerprint.header_patterns, *fingerprint.value_patterns.values()]:
            checker.check(pattern, f"fingerprint {fingerprint.name}")
        return fingerprint

    # -- structural keys ---------------------------------------------------------------

    _DIGITS = re.compile(r"[0-9]+")
    _LETTERS = re.compile(r"[A-Za-z]+")
    _RUNS = re.compile(r"(.)\1+")

    @classmethod
    def structural_key(cls, sample: Sample) -> str:
        """A hash of the head's shape that ignores values and record order.

        JSON heads hash the sorted set of dotted keys in their first 20 records; text heads
        hash the sorted set of line shapes (digits become 9, letters a, runs collapse).
        """
        if sample.binary_magic and not sample.head:
            return "binary:" + hashlib.sha256(sample.binary_magic[:8]).hexdigest()[:32]
        records = cls._json_records(sample.head)
        if records:
            keys = sorted({key for record in records for key, _ in flatten(record)})
            return "json:" + hashlib.sha256("\n".join(keys).encode()).hexdigest()[:32]
        shapes = set()
        for line in sample.head.split("\n")[:20]:
            line = line.strip()
            if not line:
                continue
            shape = cls._LETTERS.sub("a", cls._DIGITS.sub("9", line))
            shapes.add(cls._RUNS.sub(r"\1", shape)[:200])
        return "text:" + hashlib.sha256("\n".join(sorted(shapes)).encode()).hexdigest()[:32]

    @staticmethod
    def _json_records(head: str) -> list[dict[str, JsonValue]]:
        records: list[dict[str, JsonValue]] = []
        for line in head.split("\n")[:20]:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(value, dict):
                records.append(value)
        if records:
            return records
        try:
            document = json.loads(head)
        except (ValueError, RecursionError):
            return []
        if isinstance(document, dict):
            lists = [v for v in document.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
            if len(lists) == 1:
                document = lists[0]
            else:
                return [document]
        if isinstance(document, list):
            return [item for item in document[:20] if isinstance(item, dict)]
        return []
