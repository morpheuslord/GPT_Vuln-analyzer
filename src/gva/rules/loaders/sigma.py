"""Reads Sigma rules (single rules, multi-document files and correlation rules) into ``RuleSpec``."""

from __future__ import annotations

import re
import uuid
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.mapping import YamlGuard
from gva.rules.loaders.base import RuleLoader
from gva.rules.model import (
    Correlation,
    CorrelationType,
    LoadResult,
    LogSource,
    Provenance,
    RuleFormat,
    RuleSkipped,
    RuleSpec,
)

__all__ = ["SigmaLoader"]


class SigmaLoader(RuleLoader):
    """Sigma YAML in, ``RuleSpec`` out. Bad files and unsupported rules become skip reasons."""

    format = RuleFormat.SIGMA
    suffixes = (".yml", ".yaml")

    # Correlation types GVA can count; the Sigma name on the left, ours on the right.
    TYPES: ClassVar[dict[str, CorrelationType]] = {
        "event_count": CorrelationType.EVENT_COUNT,
        "value_count": CorrelationType.VALUE_COUNT,
        "value_sum": CorrelationType.VALUE_SUM,
        "temporal_ordered": CorrelationType.TEMPORAL,
    }
    # Sigma comparison operators turned into "lowest value that triggers"; GT needs one more than its count.
    OPERATOR_OFFSET: ClassVar[dict[str, int]] = {"GTE": 0, "GT": 1}
    # Sigma's level names as GVA severities.
    LEVELS: ClassVar[dict[str, Severity]] = {
        "informational": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    ATTACK_ID: ClassVar[re.Pattern[str]] = re.compile(r"^t\d{4}(?:\.\d{3})?$")
    CONDITION_WORDS: ClassVar[frozenset[str]] = frozenset({"and", "or", "not", "of", "all"})
    TOKEN: ClassVar[re.Pattern[str]] = re.compile(r"[\w*]+")
    MAX_ID = 160
    # Ids that are not UUIDs are swapped for a UUID derived from them before pySigma sees the rule.
    ID_SPACE: ClassVar[uuid.UUID] = uuid.UUID("6f1f3c52-3d0e-5a3e-9a43-67a7b1d0c0de")

    def sniff(self, text: str) -> bool:
        return "detection:" in text or "correlation:" in text

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
        from sigma.exceptions import SigmaError
        from sigma.rule import SigmaRule

        result = LoadResult()
        try:
            documents = self._documents(text, where, provenance)
            # pySigma insists on UUID ids; real-world rules use all sorts, so it only ever sees UUIDs.
            original_ids = self._uuid_ids(documents)
            collection = SigmaCollection.from_dicts(documents, collect_errors=True)
        except ConfigError as exc:
            result.skip(where, "parse", str(exc))
            return result
        except (SigmaError, yaml.YAMLError, ValueError, TypeError, AttributeError, RecursionError) as exc:
            result.skip(where, "parse", f"not a Sigma rule file: {type(exc).__name__}: {str(exc)[:160]}")
            return result
        if not collection.rules:
            # Documents that are not mappings land in the collection's own errors, not in a rule.
            errors = list(getattr(collection, "errors", None) or [])
            detail = str(errors[0])[:160] if errors else "no rules in it"
            result.skip(where, "parse", f"not a Sigma rule file: {detail}")
            return result
        # Read every rule first; a base rule is only folded away by a correlation that was actually accepted.
        loaded: list[tuple[Any, str, str, RuleSpec]] = []
        unnamed = 0
        for rule in collection.rules:
            if getattr(rule, "id", None):
                local_id = original_ids.get(str(rule.id), str(rule.id))
            else:
                local_id = f"{where[-120:]}#{unnamed}"
                unnamed += 1
            full_id = RuleSpec.full_id(provenance.source_id, local_id)
            try:
                if not isinstance(rule, SigmaRule | SigmaCorrelationRule):
                    raise RuleSkipped("parse", "filter rules are not supported")
                if rule.errors:
                    raise RuleSkipped("parse", f"invalid rule: {str(rule.errors[0])[:160]}")
                loaded.append((rule, local_id, full_id, self._spec(rule, local_id, full_id, provenance)))
            except RuleSkipped as skipped:
                result.skip(where, skipped.stage, skipped.reason, rule_id=full_id)
            except (SigmaError, ValidationError, ValueError, TypeError, KeyError, AttributeError) as exc:
                result.skip(where, "parse", f"cannot read the rule: {type(exc).__name__}: {str(exc)[:160]}", full_id)
        # A base rule a correlation points at only feeds that correlation unless it asks to be generated too.
        folded = {
            id(ref.rule)
            for rule, _, _, spec in loaded
            if isinstance(rule, SigmaCorrelationRule) and not rule.generate and spec.correlation is not None
            for ref in rule.rules or []
            if getattr(ref, "rule", None) is not None
        }
        result.rules.extend(spec for rule, _, _, spec in loaded if id(rule) not in folded)
        return result

    def _documents(self, text: str, where: str, provenance: Provenance) -> list[dict[str, Any]]:
        """The YAML documents of a file, read without aliases; documents that are not mappings are dropped.

        A detection rule with no ``logsource`` gets the one its source folder names, because pySigma
        refuses to load a rule without one.
        """
        YamlGuard.check(text, where)
        documents = [document for document in yaml.safe_load_all(text) if isinstance(document, dict)]
        if provenance.logsource is not None:
            fill = provenance.logsource.model_dump(exclude_none=True)
            for document in documents:
                if "detection" in document and not document.get("logsource") and fill:
                    document["logsource"] = dict(fill)
        return documents

    def _uuid_ids(self, documents: list[dict[str, Any]]) -> dict[str, str]:
        """Give every non-UUID ``id`` (and ``related`` / correlation reference to one) a derived UUID.

        Returns derived UUID -> the id as written, so the rule keeps the id its author gave it.
        """
        original: dict[str, str] = {}
        swapped: dict[str, str] = {}

        def swap(value: Any) -> Any:
            if not isinstance(value, str | int) or isinstance(value, bool):
                return value
            text = str(value).strip()
            if not text or len(text) > self.MAX_ID or not text.isprintable():
                return value
            try:
                return str(uuid.UUID(text))
            except ValueError:
                pass
            derived = str(uuid.uuid5(self.ID_SPACE, text))
            original[derived] = text
            swapped[text] = derived
            return derived

        for document in documents:
            if "id" in document:
                document["id"] = swap(document["id"])
        # References come second, so a rule defined further down the file is already in ``swapped``.
        for document in documents:
            related = document.get("related")
            for entry in related if isinstance(related, list) else []:
                if isinstance(entry, dict) and "id" in entry:
                    entry["id"] = swapped.get(str(entry["id"]).strip(), swap(entry["id"]))
            correlation = document.get("correlation")
            names = correlation.get("rules") if isinstance(correlation, dict) else None
            if isinstance(correlation, dict) and isinstance(names, list):
                correlation["rules"] = [swapped.get(name, name) if isinstance(name, str) else name for name in names]
        return original

    def _spec(self, rule: Any, local_id: str, full_id: str, provenance: Provenance) -> RuleSpec:
        from sigma.correlations import SigmaCorrelationRule

        level = self.LEVELS.get(str(rule.level).lower(), Severity.MEDIUM) if rule.level else Severity.MEDIUM
        if isinstance(rule, SigmaCorrelationRule):
            source, detection, correlation = self._correlation(rule, level)
        else:
            source, detection, correlation = rule.logsource, rule.detection.to_dict(), None
        tags = [f"{tag.namespace}.{tag.name}" for tag in rule.tags]
        return RuleSpec(
            id=full_id,
            local_id=local_id,
            title=(rule.title or local_id)[:300],
            description=(rule.description or "")[:4000],
            author=(rule.author or "")[:500],
            level=level,
            status=str(rule.status).lower() if rule.status else "stable",
            logsource=LogSource(product=source.product, service=source.service, category=source.category),
            detection=detection,
            correlation=correlation,
            tags=tags,
            attack=self.attack_ids(tags),
            references=[str(ref)[:300] for ref in rule.references[:20]],
            falsepositives=[str(item)[:300] for item in rule.falsepositives[:20]],
            provenance=provenance,
        )

    @classmethod
    def attack_ids(cls, tags: Any) -> list[str]:
        """``attack.t1562.008`` becomes ``T1562.008``; tactics and anything else are dropped."""
        found: list[str] = []
        for tag in tags:
            namespace, _, name = str(tag).lower().partition(".")
            if namespace == "attack" and cls.ATTACK_ID.match(name):
                found.append(name.upper())
        return list(dict.fromkeys(found))

    def _correlation(self, rule: Any, level: Severity) -> tuple[Any, dict[str, Any], Correlation]:
        """Merge the referenced rules into one detection and describe the counting around it."""
        name = str(rule.type).lower()
        kind = self.TYPES.get(name)
        if name == "temporal":
            raise RuleSkipped("parse", "unordered temporal correlations are not supported yet")
        if kind is None:
            raise RuleSkipped("parse", f"correlation type {name} is not supported")
        if rule.aliases and len(rule.aliases):
            raise RuleSkipped("parse", "correlation field aliases are not supported")
        condition = rule.condition
        if not hasattr(condition, "op"):
            raise RuleSkipped("parse", "extended correlation conditions are not supported")
        offset = self.OPERATOR_OFFSET.get(condition.op.name)
        if offset is None:
            raise RuleSkipped("parse", f"correlation operator {condition.op.name.lower()} is not supported")
        if isinstance(condition.fieldref, list):
            raise RuleSkipped("parse", "a correlation over several fields is not supported")
        if kind is not CorrelationType.TEMPORAL and not float(condition.count).is_integer():
            raise RuleSkipped("parse", "a correlation threshold that is not a whole number is not supported")
        sources = [getattr(ref, "rule", None) for ref in rule.rules or []]
        if not sources or any(source is None or not hasattr(source, "detection") for source in sources):
            raise RuleSkipped("parse", "the correlation points at rules that are missing or not plain rules")
        plain: list[Any] = list(sources)  # every entry was just checked to be a rule
        first = plain[0].logsource
        if any(self._triple(source.logsource) != self._triple(first) for source in plain):
            raise RuleSkipped("parse", "the referenced rules use different log sources")
        detection: dict[str, Any] = {}
        branches: list[str] = []
        for ref, source in zip(rule.rules, plain, strict=True):
            key = re.sub(r"\W", "_", ref.reference)
            if key == "condition":
                key = "ref_condition"  # "condition" is the one name a selection must not take
            if key in branches:
                continue  # the same rule named twice is one branch
            branches.append(key)
            self._merge(detection, key, source.detection.to_dict())
        if kind is CorrelationType.TEMPORAL:
            for key in branches:
                # A temporal step needs one named selection to wait for, so each branch must be a single selection.
                name = detection[f"{key}__condition"]
                if not re.fullmatch(r"\w+", name) or name not in detection:
                    raise RuleSkipped("parse", "temporal correlation over compound conditions is not supported")
                detection[key] = detection[name]
        conditions = [detection.pop(f"{key}__condition") for key in branches]
        detection["condition"] = branches if kind is CorrelationType.TEMPORAL else conditions
        threshold = 1 if kind is CorrelationType.TEMPORAL else int(condition.count) + offset
        correlation = Correlation(
            type=kind,
            group_by=list(rule.group_by or []),
            timespan_s=rule.timespan.seconds,
            field=condition.fieldref,
            bands={level.name.lower(): max(threshold, 1)},
            sequence=branches if kind is CorrelationType.TEMPORAL else [],
        )
        return first, detection, correlation

    def _merge(self, merged: dict[str, Any], key: str, parts: dict[str, Any]) -> None:
        """Copy one referenced rule's selections into ``merged`` as ``<key>__<name>``, plus its renamed condition."""
        raw = parts["condition"]
        expressions = raw if isinstance(raw, list) else [raw]
        if any("|" in expression for expression in expressions):
            raise RuleSkipped("parse", "referenced rule uses an old aggregation condition")
        for name, body in parts.items():
            if name != "condition":
                merged[f"{key}__{name}"] = body
        renamed = [f"({self.TOKEN.sub(lambda m: self._rename(m.group(0), key), e)})" for e in expressions]
        merged[f"{key}__condition"] = " or ".join(renamed) if len(renamed) > 1 else renamed[0][1:-1]

    @staticmethod
    def _triple(source: Any) -> tuple[Any, Any, Any]:
        return source.product, source.service, source.category

    def _rename(self, word: str, key: str) -> str:
        if word == "them":
            return f"{key}__*"
        if word in self.CONDITION_WORDS or word.isdigit():
            return word
        return f"{key}__{word}"
