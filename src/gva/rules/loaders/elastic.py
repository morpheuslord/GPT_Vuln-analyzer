"""Elastic loader: detection-rules ``.toml`` files whose query is KQL, as Sigma detections.

Supported: ``type = "query"`` and ``type = "threshold"`` with ``language = "kuery"``. Fields keep their
ECS names and the rule asks for the ``ecs`` field map. EQL, machine learning, new terms, ES|QL and
threat match rules need a search engine behind them, so they are skipped with the reason.

The KQL subset: ``field:value``, ``field:(a or b)``, ``*`` and ``?`` wildcards, quoted phrases,
``and`` / ``or`` / ``not``, parentheses, numeric ranges (``field >= 10``) and ``field:*`` (exists).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, ClassVar, Literal

from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.rules.loaders.base import RuleLoader
from gva.rules.loaders.literals import SigmaText
from gva.rules.model import (
    MAX_TIMESPAN_S,
    Correlation,
    CorrelationType,
    LoadResult,
    LogSource,
    Provenance,
    RuleFormat,
    RuleSkipped,
    RuleSpec,
)

__all__ = ["ElasticTomlLoader", "KqlParser", "KqlSigmaBuilder"]

Value = str | int | float


@dataclass(frozen=True)
class KqlLeaf:
    """One field test. ``op`` is eq, exists, lt, lte, gt or gte; several values mean any (or all)."""

    field: str
    op: str
    values: tuple[Value, ...] = ()
    match_all: bool = False


@dataclass(frozen=True)
class KqlNot:
    child: KqlNode


@dataclass(frozen=True)
class KqlBool:
    op: Literal["and", "or"]
    children: tuple[KqlNode, ...]


KqlNode = KqlLeaf | KqlNot | KqlBool


class KqlParser:
    """Recursive-descent parser for the KQL subset. Raises ``RuleSkipped`` for anything outside it."""

    MAX_LENGTH = 20_000
    MAX_DEPTH = 50
    FIELD = re.compile(r"[A-Za-z_@][\w.@-]*")
    NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
    COMPARE = re.compile(r"<=|>=|<|>")
    COMPARE_NAMES: ClassVar[dict[str, str]] = {"<": "lt", "<=": "lte", ">": "gt", ">=": "gte"}

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.depth = 0

    def parse(self) -> KqlNode:
        if len(self.text) > self.MAX_LENGTH:
            raise RuleSkipped("parse", f"KQL query longer than {self.MAX_LENGTH} characters")
        if not self.text.strip():
            raise RuleSkipped("parse", "the query is empty")
        try:
            node = self._or(None)
        except RecursionError:
            raise RuleSkipped("parse", "KQL query nested too deeply") from None
        self._space()
        if self.pos < len(self.text):
            raise RuleSkipped("parse", f"unsupported KQL near position {self.pos}")
        return node

    # -- grammar ---------------------------------------------------------------------------------

    def _or(self, field: str | None) -> KqlNode:
        parts = [self._and(field)]
        while self._keyword("or"):
            parts.append(self._and(field))
        return self._join("or", parts)

    def _and(self, field: str | None) -> KqlNode:
        parts = [self._not(field)]
        while self._keyword("and"):
            parts.append(self._not(field))
        return self._join("and", parts)

    def _not(self, field: str | None) -> KqlNode:
        if not self._keyword("not"):
            return self._primary(field)
        self._enter()
        child = self._not(field)
        self.depth -= 1
        return KqlNot(child)

    def _primary(self, field: str | None) -> KqlNode:
        self._space()
        if self._peek() == "(":
            self._enter()
            self.pos += 1
            node = self._or(field)
            self._space()
            if self._peek() != ")":
                raise RuleSkipped("parse", f"missing ) near position {self.pos}")
            self.pos += 1
            self.depth -= 1
            return node
        if field is None:
            return self._field_clause()
        return self._value_leaf(field)

    def _field_clause(self) -> KqlNode:
        match = self.FIELD.match(self.text, self.pos)
        if match is None:
            raise RuleSkipped("parse", f"free text or unsupported KQL near position {self.pos}")
        name = match.group()
        self.pos = match.end()
        self._space()
        if self._peek() == ":":
            self.pos += 1
            self._space()
            if self._peek() == "{":
                raise RuleSkipped("parse", "nested field queries are not supported")
            return self._primary(name)
        compare = self.COMPARE.match(self.text, self.pos)
        if compare is None:
            raise RuleSkipped("parse", f"free text or unsupported KQL near position {self.pos}")
        self.pos = compare.end()
        self._space()
        number = self.NUMBER.match(self.text, self.pos)
        if number is None or not self._boundary(number.end()):
            raise RuleSkipped("parse", f"range on {name} is not numeric (dates are not supported)")
        self.pos = number.end()
        text = number.group()
        return KqlLeaf(name, self.COMPARE_NAMES[compare.group()], (float(text) if "." in text else int(text),))

    def _value_leaf(self, field: str) -> KqlNode:
        raw, quoted = self._raw_value()
        if raw == [("*", False)]:
            return KqlLeaf(field, "exists")
        return KqlLeaf(field, "eq", (self._sigma_value(raw, quoted),))

    # -- tokens ----------------------------------------------------------------------------------

    def _raw_value(self) -> tuple[list[tuple[str, bool]], bool]:
        """A value as (character, is_escaped_or_quoted) pairs, so wildcards stay distinguishable."""
        text, n = self.text, len(self.text)
        chars: list[tuple[str, bool]] = []
        if self._peek() == '"':
            self.pos += 1
            while self.pos < n and text[self.pos] != '"':
                if text[self.pos] == "\\" and self.pos + 1 < n:
                    self.pos += 1
                chars.append((text[self.pos], True))
                self.pos += 1
            if self.pos >= n:
                raise RuleSkipped("parse", "unterminated quoted phrase")
            self.pos += 1
            return chars, True
        while self.pos < n and not text[self.pos].isspace() and text[self.pos] not in "()":
            if text[self.pos] == "\\" and self.pos + 1 < n:
                self.pos += 1
                chars.append((text[self.pos], True))
            else:
                chars.append((text[self.pos], False))
            self.pos += 1
        if not chars:
            raise RuleSkipped("parse", f"a value is missing near position {self.pos}")
        return chars, False

    @staticmethod
    def _sigma_value(chars: list[tuple[str, bool]], quoted: bool) -> Value:
        """Sigma text for a value: escaped characters are literal, bare ``*`` and ``?`` are wildcards."""
        parts: list[str] = []
        wildcard = False
        for char, literal in chars:
            if not literal and char in "*?":
                parts.append(char)
                wildcard = True
            else:
                parts.append(SigmaText.literal(char))
        text = "".join(parts)
        if not quoted and not wildcard and re.fullmatch(r"-?\d{1,18}", text):
            return int(text)
        return text

    def _space(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _boundary(self, end: int) -> bool:
        return end >= len(self.text) or self.text[end].isspace() or self.text[end] in "()"

    def _keyword(self, word: str) -> bool:
        self._space()
        end = self.pos + len(word)
        if self.text[self.pos : end].lower() == word and self._boundary(end):
            self.pos = end
            return True
        return False

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > self.MAX_DEPTH:
            raise RuleSkipped("parse", f"KQL nested deeper than {self.MAX_DEPTH} levels")

    @staticmethod
    def _join(op: Literal["and", "or"], parts: list[KqlNode]) -> KqlNode:
        """One node for ``parts``: same-operator groups flattened, same-field values merged."""
        flat: list[KqlNode] = []
        for part in parts:
            flat.extend(part.children if isinstance(part, KqlBool) and part.op == op else [part])
        if len(flat) == 1:
            return flat[0]
        leaves = [p for p in flat if isinstance(p, KqlLeaf)]
        if len(leaves) == len(flat) and len({p.field for p in leaves}) == 1 and all(p.op == "eq" for p in leaves):
            if op == "or" and not any(p.match_all for p in leaves):
                return KqlLeaf(leaves[0].field, "eq", tuple(v for p in leaves for v in p.values))
            if op == "and" and all(len(p.values) == 1 and not p.match_all for p in leaves):
                return KqlLeaf(leaves[0].field, "eq", tuple(p.values[0] for p in leaves), match_all=True)
        return KqlBool(op, tuple(flat))


class KqlSigmaBuilder:
    """Turns a KQL tree into a Sigma detection: one named selection per field test, plus a condition."""

    MAX_LEAVES = 200
    DATASET_FIELDS = frozenset({"event.dataset", "data_stream.dataset"})

    def __init__(self) -> None:
        self.selections: dict[str, dict[str, Any]] = {}
        # event.dataset values the query asks for, used to tell which log source generic indices hold.
        self.datasets: list[str] = []

    def build(self, tree: KqlNode) -> dict[str, Any]:
        condition = self._condition(tree, negated=False)
        return {**self.selections, "condition": condition}

    def _condition(self, node: KqlNode, negated: bool) -> str:
        if isinstance(node, KqlNot):
            return f"not {self._wrap(node.child, negated=not negated)}"
        if isinstance(node, KqlBool):
            return f" {node.op} ".join(self._wrap(child, negated) for child in node.children)
        return self._leaf(node, negated)

    def _wrap(self, node: KqlNode, negated: bool) -> str:
        text = self._condition(node, negated)
        return f"({text})" if isinstance(node, KqlBool) else text

    def _leaf(self, leaf: KqlLeaf, negated: bool) -> str:
        if len(self.selections) >= self.MAX_LEAVES:
            raise RuleSkipped("parse", f"more than {self.MAX_LEAVES} field tests in one query")
        if leaf.op == "exists":
            key, value = f"{leaf.field}|exists", True
        else:
            modifier = "" if leaf.op == "eq" else f"|{leaf.op}"
            if leaf.match_all and len(leaf.values) > 1:
                modifier += "|all"
            key = f"{leaf.field}{modifier}"
            value = leaf.values[0] if len(leaf.values) == 1 else list(leaf.values)
            if leaf.field in self.DATASET_FIELDS and leaf.op == "eq" and not negated:
                self.datasets.extend(v for v in leaf.values if isinstance(v, str))
        name = f"sel_{len(self.selections) + 1}"
        self.selections[name] = {key: value}
        return name


class ElasticTomlLoader(RuleLoader):
    format = RuleFormat.ELASTIC_TOML
    suffixes = (".toml",)

    # Rule types that need a search engine, a model or a second data set; they cannot run on one log line.
    UNSUPPORTED_TYPES: ClassVar[dict[str, str]] = {
        "eql": "EQL (event sequence) queries are not supported",
        "machine_learning": "machine learning rules are not supported",
        "new_terms": "new-terms rules need history of earlier values, which is not supported",
        "esql": "ES|QL queries are not supported",
        "threat_match": "indicator match rules are not supported",
        "saved_query": "saved queries are not supported",
    }
    # Index pattern -> log source. A None means "generic index": the event.dataset in the query decides.
    INDEX_SOURCES: ClassVar[list[tuple[str, LogSource | None]]] = [
        ("logs-aws*", LogSource(product="aws", service="cloudtrail")),
        ("logs-azure.signinlogs*", LogSource(product="azure", service="signinlogs")),
        ("logs-azure.auditlogs*", LogSource(product="azure", service="auditlogs")),
        ("logs-azure.activitylogs*", LogSource(product="azure", service="activitylogs")),
        ("logs-azure*", LogSource(product="azure", service="activitylogs")),
        ("logs-gcp*", LogSource(product="gcp", service="gcp.audit")),
        ("logs-o365*", LogSource(product="m365", service="audit")),
        ("logs-okta*", LogSource(product="okta", service="okta")),
        ("logs-github*", LogSource(product="github", service="audit")),
        ("logs-system.auth*", LogSource(product="linux", service="auth")),
        ("logs-system.syslog*", LogSource(product="linux", service="syslog")),
        ("logs-windows.sysmon*", LogSource(product="windows", service="sysmon")),
        ("logs-windows.powershell*", LogSource(product="windows", service="powershell")),
        ("logs-windows*", LogSource(product="windows")),
        ("winlogbeat-*", LogSource(product="windows")),
        ("logs-network_traffic.dns*", LogSource(category="dns")),
        ("logs-network_traffic.http*", LogSource(category="webserver")),
        ("logs-network_traffic.*", LogSource(category="network_connection")),
        ("packetbeat-*", LogSource(category="network_connection")),
        ("logs-endpoint.events.process*", LogSource(category="process_creation")),
        ("logs-endpoint.events.network*", LogSource(category="network_connection")),
        ("logs-endpoint.events.file*", LogSource(category="file_event")),
        ("logs-endpoint.events.registry*", LogSource(category="registry_set")),
        ("filebeat-*", None),
        ("auditbeat-*", None),
        ("logs-*", None),
    ]
    # event.dataset prefix -> log source, for the generic indices above.
    DATASET_SOURCES: ClassVar[list[tuple[str, LogSource]]] = [
        ("aws.cloudtrail", LogSource(product="aws", service="cloudtrail")),
        ("azure.signinlogs", LogSource(product="azure", service="signinlogs")),
        ("azure.auditlogs", LogSource(product="azure", service="auditlogs")),
        ("azure.activitylogs", LogSource(product="azure", service="activitylogs")),
        ("gcp.audit", LogSource(product="gcp", service="gcp.audit")),
        ("o365.audit", LogSource(product="m365", service="audit")),
        ("okta", LogSource(product="okta", service="okta")),
        ("github.audit", LogSource(product="github", service="audit")),
        ("system.auth", LogSource(product="linux", service="auth")),
        ("system.syslog", LogSource(product="linux", service="syslog")),
        ("zeek.dns", LogSource(product="zeek", service="dns")),
        ("zeek.http", LogSource(product="zeek", service="http")),
        ("zeek.conn", LogSource(product="zeek", service="conn")),
        ("network_traffic.dns", LogSource(category="dns")),
        ("network_traffic.http", LogSource(category="webserver")),
    ]
    SEVERITY_BY_RISK: ClassVar[tuple[tuple[int, Severity], ...]] = (
        (21, Severity.LOW),
        (47, Severity.MEDIUM),
        (73, Severity.HIGH),
    )
    WINDOW = re.compile(r"^now-(\d+)([smhd])$")
    UNIT_SECONDS: ClassVar[dict[str, int]] = {"s": 1, "m": 60, "h": 3600, "d": 86_400}
    DEFAULT_WINDOW_S = 360  # Elastic's own default look-back of six minutes
    ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
    MAX_FIELDS = 8

    def sniff(self, text: str) -> bool:
        return "[rule]" in text

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        result = LoadResult()
        try:
            document = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:
            result.skip(where, "parse", f"not valid TOML ({type(exc).__name__})")
            return result
        rule = document.get("rule")
        if not isinstance(rule, dict):
            result.skip(where, "parse", "no [rule] table")
            return result
        raw_id = rule.get("rule_id")
        rule_id = RuleSpec.full_id(provenance.source_id, raw_id) if isinstance(raw_id, str) and raw_id else None
        try:
            result.rules.append(self._build(document, rule, provenance))
        except RuleSkipped as exc:
            result.skip(where, exc.stage, exc.reason, rule_id)
        except (ValidationError, ValueError, TypeError) as exc:
            result.skip(where, "map", f"not a usable rule ({type(exc).__name__})", rule_id)
        return result

    # -- one rule --------------------------------------------------------------------------------

    def _build(self, document: dict[str, Any], rule: dict[str, Any], provenance: Provenance) -> RuleSpec:
        raw_id = rule.get("rule_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise RuleSkipped("parse", "the rule has no rule_id")
        local_id = raw_id.strip()
        metadata = document.get("metadata")
        maturity = metadata.get("maturity") if isinstance(metadata, dict) else None
        if maturity == "deprecated":
            raise RuleSkipped("map", "the rule is deprecated")
        kind = str(rule.get("type", "query"))
        if kind in self.UNSUPPORTED_TYPES:
            raise RuleSkipped("map", self.UNSUPPORTED_TYPES[kind])
        if kind not in ("query", "threshold"):
            raise RuleSkipped("map", f"rule type {kind!r} is not supported")
        language = str(rule.get("language", "kuery"))
        if language != "kuery":
            raise RuleSkipped("map", f"query language {language!r} is not supported, only KQL")
        query = rule.get("query")
        if not isinstance(query, str):
            raise RuleSkipped("parse", "the rule has no query")
        builder = KqlSigmaBuilder()
        detection = builder.build(KqlParser(query).parse())
        level = self._level(rule)
        tags, attack = self._threats(rule)
        return RuleSpec(
            id=RuleSpec.full_id(provenance.source_id, local_id),
            local_id=local_id,
            title=str(rule.get("name") or local_id)[:300],
            description=str(rule.get("description") or "").strip()[:4000],
            author=", ".join(a for a in self._strings(rule.get("author")))[:500],
            level=level,
            status="stable" if maturity == "production" else "experimental",
            logsource=self._logsource(rule.get("index"), builder.datasets),
            detection=detection,
            correlation=self._threshold(rule, level) if kind == "threshold" else None,
            fieldmap="ecs",
            tags=[*self._strings(rule.get("tags")), *tags],
            attack=attack,
            references=self._strings(rule.get("references")),
            falsepositives=self._strings(rule.get("false_positives")),
            provenance=provenance,
        )

    @staticmethod
    def _strings(value: Any) -> list[str]:
        if isinstance(value, str):
            return [value]
        return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []

    def _level(self, rule: dict[str, Any]) -> Severity:
        severity = rule.get("severity")
        if isinstance(severity, str) and severity.strip().lower() in ("low", "medium", "high", "critical"):
            return Severity.parse(severity)
        score = rule.get("risk_score")
        if isinstance(score, int) and not isinstance(score, bool):
            return next((level for limit, level in self.SEVERITY_BY_RISK if score <= limit), Severity.CRITICAL)
        return Severity.MEDIUM

    def _logsource(self, indices: Any, datasets: list[str]) -> LogSource:
        """The one log source the rule's index patterns point at; a skip when none or several do."""
        found: dict[str, LogSource] = {}
        for index in self._strings(indices):
            pattern = index.strip().lower()
            entry = next(((known, src) for known, src in self.INDEX_SOURCES if fnmatchcase(pattern, known)), None)
            if entry is None:
                continue  # an index we know nothing about
            candidates = [entry[1]] if entry[1] is not None else [self._by_dataset(d) for d in datasets]
            for source in candidates:
                if source is not None:
                    found[source.label()] = source
        if not found:
            shown = ", ".join(self._strings(indices))[:120] or "(none)"
            raise RuleSkipped("map", f"no known log source for index {shown}")
        if len(found) > 1:
            raise RuleSkipped("map", f"the indices span several log sources: {', '.join(sorted(found))}")
        return next(iter(found.values()))

    def _by_dataset(self, dataset: str) -> LogSource | None:
        core = dataset.strip().lower().rstrip("*")
        if len(core) < 3:
            return None
        for prefix, source in self.DATASET_SOURCES:
            if core.startswith(prefix) or prefix.startswith(core):
                return source
        return None

    def _threshold(self, rule: dict[str, Any], level: Severity) -> Correlation:
        threshold = rule.get("threshold")
        if not isinstance(threshold, dict):
            raise RuleSkipped("map", "a threshold rule without a [rule.threshold] table")
        if threshold.get("cardinality"):
            raise RuleSkipped("map", "threshold cardinality is not supported")
        value = threshold.get("value")
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise RuleSkipped("map", "the threshold value must be a whole number of at least 1")
        group_by = self._strings(threshold.get("field"))
        if len(group_by) > self.MAX_FIELDS:
            raise RuleSkipped("map", f"threshold groups by more than {self.MAX_FIELDS} fields")
        return Correlation(
            type=CorrelationType.EVENT_COUNT,
            group_by=group_by,
            timespan_s=self._window(rule.get("from")),
            bands={level.name.lower(): value},
        )

    def _window(self, value: Any) -> int:
        """Seconds in ``now-180m``-style look-back text; Elastic's default when the rule has none."""
        if value is None:
            return self.DEFAULT_WINDOW_S
        match = self.WINDOW.match(str(value).strip())
        if match is None:
            raise RuleSkipped("map", f"cannot read the time window {str(value)[:40]!r}")
        seconds = int(match.group(1)) * self.UNIT_SECONDS[match.group(2)]
        if not 1 <= seconds <= MAX_TIMESPAN_S:
            raise RuleSkipped("map", "the time window is outside 1 second to 7 days")
        return seconds

    def _threats(self, rule: dict[str, Any]) -> tuple[list[str], list[str]]:
        """(Sigma-style ``attack.*`` tags, technique ids) from the MITRE ATT&CK ``threat`` tables."""
        tags: list[str] = []
        ids: list[str] = []
        for threat in self._tables(rule.get("threat")):
            tactic = threat.get("tactic")
            if isinstance(tactic, dict) and isinstance(tactic.get("name"), str):
                tags.append("attack." + re.sub(r"\W+", "_", tactic["name"].strip().lower()).strip("_"))
            for technique in self._tables(threat.get("technique")):
                for entry in [technique, *self._tables(technique.get("subtechnique"))]:
                    found = str(entry.get("id", "")).strip().upper()
                    if self.ATTACK_ID.match(found):
                        ids.append(found)
                        tags.append(f"attack.{found.lower()}")
        return list(dict.fromkeys(tags)), list(dict.fromkeys(ids))

    @staticmethod
    def _tables(value: Any) -> list[dict[str, Any]]:
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
