"""Wazuh XML rules: ``<group><rule id level>`` with ``<match>``, ``<regex>``, ``<field>`` and friends.

Wazuh rules lean on decoders GVA does not have, so only what can be read from a log line is kept:
the full line (``message``), ``program``, ``src_ip``, ``dst_ip``, ``user``, ``url``, ``id``, ``status``,
``protocol``, ``action`` and any ``<field name="x">``. A rule that needs anything else is skipped with
a reason, never loaded half-understood. Every rule is read through the ``wazuh`` field map.

Parents (``<if_sid>``, ``<if_group>``) are merged into the child's conditions. They are resolved among
every file handed to ``parse_files`` (``LoaderRegistry.load_dir`` hands it a whole folder);
``parse`` sees one file, so a parent that lives
in another file makes the child skip with a clear reason.

Known gap: Wazuh matches case-sensitively, Sigma's ``contains`` and friends do not, so a rule may fire
on a differently-cased line. That errs towards showing the user one more hit, not one less.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeET
from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.rules.loaders.base import RuleLoader
from gva.rules.loaders.literals import Re2Regex, SigmaText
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

if TYPE_CHECKING:
    # Only a type for annotations; every document is parsed with defusedxml.
    from xml.etree.ElementTree import Element  # nosec B405

__all__ = ["OsPattern", "WazuhXmlLoader"]


class _ChainTooDeep(RuleSkipped):
    """The if_sid chain is too deep *as seen from one entry point*; a shallower visit of the rule may still work."""


class _Unsupported(Exception):
    """A pattern uses syntax this loader cannot turn into a safe Sigma value."""


class OsPattern:
    """Turns a Wazuh ``osmatch`` / ``osregex`` / ``pcre2`` pattern into Sigma values.

    ``alternatives(text, kind)`` gives ``(modifier, value)`` pairs, one per ``|`` alternative: ``""``
    (equals), ``contains``, ``startswith``, ``endswith`` for plain text, ``re`` for a real regex.
    """

    MAX_LENGTH = 2000
    MAX_ALTERNATIVES = 200
    # OS_Regex escapes written as RE2 character classes.
    CLASSES: ClassVar[dict[str, str]] = {
        "w": "[A-Za-z0-9@_-]",
        "W": "[^A-Za-z0-9@_-]",
        "d": "[0-9]",
        "D": "[^0-9]",
        "s": "[ \\t]",
        "S": "[^ \\t]",
        "p": "[()*+,.:;<=>?\\[\\]!\"'#$%&|{}-]",
        "t": "\\t",
        ".": ".",
    }

    @classmethod
    def alternatives(cls, text: str, kind: str) -> list[tuple[str, str]]:
        text = text.strip()
        if not text:
            raise _Unsupported("empty pattern")
        if len(text) > cls.MAX_LENGTH:
            raise _Unsupported("pattern longer than 2000 characters")
        if text.startswith("!"):
            raise _Unsupported("negated pattern")
        if kind == "pcre2":
            return [("re", cls._pcre(text))]
        if kind not in ("osmatch", "osregex"):
            raise _Unsupported(f"unknown pattern type {kind!r}")
        parts = cls._split(text, regex=kind == "osregex")
        if len(parts) > cls.MAX_ALTERNATIVES:
            raise _Unsupported("more than 200 alternatives")
        return [cls._one(tokens, start, end) for tokens, start, end in parts]

    @classmethod
    def _pcre(cls, text: str) -> str:
        return cls._checked(text)

    @staticmethod
    def _checked(regex: str) -> str:
        problem = Re2Regex.problem(regex)
        if problem:
            raise _Unsupported(f"regex RE2 cannot run: {problem}")
        return regex

    @classmethod
    def _split(cls, text: str, regex: bool) -> list[tuple[list[tuple[bool, str]], bool, bool]]:
        """Cut ``text`` at unescaped ``|``, then read each alternative as ``(tokens, anchored_start, anchored_end)``."""
        pieces: list[str] = []
        buffer: list[str] = []
        i = 0
        while i < len(text):
            ch = text[i]
            if regex and ch == "\\" and i + 1 < len(text):
                buffer.append(text[i : i + 2])
                i += 2
                continue
            if ch == "|":
                pieces.append("".join(buffer))
                buffer = []
            else:
                buffer.append(ch)
            i += 1
        pieces.append("".join(buffer))
        return [cls._alternative(piece, regex) for piece in pieces]

    @classmethod
    def _alternative(cls, piece: str, regex: bool) -> tuple[list[tuple[bool, str]], bool, bool]:
        start = piece.startswith("^")
        body = piece[1:] if start else piece
        # A "$" is an anchor unless an odd number of backslashes escapes it.
        end = body.endswith("$") and (len(body) - 1 - len(body[:-1].rstrip("\\"))) % 2 == 0
        body = body[:-1] if end else body
        if not body:
            raise _Unsupported("empty alternative")
        tokens: list[tuple[bool, str]] = []
        i = 0
        while i < len(body):
            ch = body[i]
            if regex and ch == "\\":
                i += 1
                if i >= len(body):
                    raise _Unsupported("pattern ends with a lone backslash")
                tokens.append(cls._escape(body[i]))
            elif regex and ch in "+*":
                if not tokens:
                    raise _Unsupported("a quantifier with nothing before it")
                is_regex, last = tokens[-1]
                if is_regex and last[-1] in "+*":
                    raise _Unsupported("two quantifiers in a row")
                tokens[-1] = (True, (last if is_regex else Re2Regex.escape(last)) + ch)
            else:
                tokens.append((False, ch))
            i += 1
        return tokens, start, end

    @classmethod
    def _escape(cls, ch: str) -> tuple[bool, str]:
        if ch in cls.CLASSES:
            return (True, cls.CLASSES[ch])
        if ch.isalnum():
            raise _Unsupported(f"unknown escape \\{ch}")
        return (False, ch)

    @classmethod
    def _one(cls, tokens: list[tuple[bool, str]], start: bool, end: bool) -> tuple[str, str]:
        if not any(is_regex for is_regex, _ in tokens):
            literal = "".join(piece for _, piece in tokens)
            if start and end:
                return "", SigmaText.literal(literal)
            return ("startswith" if start else "endswith" if end else "contains"), SigmaText.literal(literal)
        body = "".join(piece if is_regex else Re2Regex.escape(piece) for is_regex, piece in tokens)
        return "re", cls._checked(("^" if start else "") + body + ("$" if end else ""))


@dataclass
class _Clause:
    """A set of named selections and the boolean expression over them (``None`` means no condition)."""

    selections: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    expr: str | None = None

    MAX_EXPR: ClassVar[int] = 20_000

    def both(self, other: _Clause) -> _Clause:
        return self._join(other, "and")

    def either(self, other: _Clause) -> _Clause:
        # A side without a condition matches everything, so the whole OR does too.
        if self.expr is None or other.expr is None:
            return _Clause({**self.selections, **other.selections}, None)
        return self._join(other, "or")

    def _join(self, other: _Clause, word: str) -> _Clause:
        selections = {**self.selections, **other.selections}
        if self.expr is None or other.expr is None:
            return _Clause(selections, self.expr or other.expr)
        expr = f"({self.expr}) {word} ({other.expr})"
        if len(expr) > self.MAX_EXPR:
            raise RuleSkipped("map", "the if_sid chain is too large to merge")
        return _Clause(selections, expr)


@dataclass
class _WazuhRule:
    """One ``<rule>`` as read from the XML, before parents are merged in."""

    id: str
    where: str
    level: int
    attrs: dict[str, str]
    groups: list[str]
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    if_sid: list[str] = field(default_factory=list)
    if_group: list[str] = field(default_factory=list)
    if_matched_sid: list[str] = field(default_factory=list)
    if_matched_group: list[str] = field(default_factory=list)
    same: list[str] = field(default_factory=list)
    own: _Clause = field(default_factory=_Clause)
    problem: str | None = None

    @property
    def is_frequency(self) -> bool:
        return "frequency" in self.attrs

    @property
    def has_matched_parent(self) -> bool:
        return bool(self.if_matched_sid or self.if_matched_group)


class _Resolver:
    """Merges each rule's parents into one clause, across every rule that was loaded together."""

    MAX_DEPTH = 25
    DEEP_REASON = "if_sid chain is more than 25 rules deep"

    def __init__(self, rules: dict[str, _WazuhRule]) -> None:
        self.rules = rules
        self.by_group: dict[str, list[_WazuhRule]] = {}
        for rule in rules.values():
            for name in rule.groups:
                self.by_group.setdefault(name, []).append(rule)
        self._memo: dict[str, _Clause | RuleSkipped] = {}
        self._too_deep_at: dict[str, int] = {}  # rule id -> the shallowest stack depth where it ran too deep

    def effective(self, rule: _WazuhRule, stack: tuple[str, ...] = ()) -> _Clause:
        """The rule's own conditions AND (any of its if_sid / if_group parents)."""
        cached = self._memo.get(rule.id)
        if isinstance(cached, RuleSkipped):
            raise cached
        if cached is not None:
            return cached
        if len(stack) >= self._too_deep_at.get(rule.id, self.MAX_DEPTH + 1):
            raise _ChainTooDeep("map", self.DEEP_REASON)
        try:
            clause = self._merge(rule, stack)
        except _ChainTooDeep:
            # Depends on the path taken to get here, so only remember how deep it went wrong.
            self._too_deep_at[rule.id] = min(len(stack), self._too_deep_at.get(rule.id, len(stack)))
            raise
        except RuleSkipped as skip:
            # Remember failures too, or a tangled chain of parents is walked once per path through it.
            self._memo[rule.id] = skip
            raise
        self._memo[rule.id] = clause
        return clause

    def _merge(self, rule: _WazuhRule, stack: tuple[str, ...]) -> _Clause:
        if rule.id in stack:
            raise RuleSkipped("map", "if_sid chain loops")
        if len(stack) >= self.MAX_DEPTH:
            raise _ChainTooDeep("map", self.DEEP_REASON)
        if rule.problem:
            raise RuleSkipped("map", f"depends on rule {rule.id}, which cannot run: {rule.problem}")
        if rule.is_frequency:
            raise RuleSkipped("map", f"depends on rule {rule.id}, a frequency rule, which cannot be a parent")
        return rule.own.both(self._parents(rule.if_sid, rule.if_group, (*stack, rule.id)))

    def counted(self, rule: _WazuhRule) -> _Clause:
        """What a frequency rule counts.

        With ``if_matched_*`` Wazuh counts the earlier events of that parent, and the rule's own tags describe the
        event that triggers the alert. GVA has one selection for both, so such a rule can only be counted when it
        has no conditions of its own. Without ``if_matched_*`` the rule counts its own matches.
        """
        if rule.problem:
            raise RuleSkipped("map", rule.problem)
        stack = (rule.id,)
        if not rule.has_matched_parent:
            return rule.own.both(self._parents(rule.if_sid, rule.if_group, stack))
        if rule.own.expr is not None or rule.if_sid or rule.if_group:
            raise RuleSkipped(
                "map", "a frequency rule with if_matched_* and its own conditions would need a separate trigger event"
            )
        return self._parents(rule.if_matched_sid, rule.if_matched_group, stack)

    def _parents(self, sids: list[str], groups: list[str], stack: tuple[str, ...]) -> _Clause:
        found: list[_WazuhRule] = []
        missing: list[str] = []
        for sid in sids:
            parent = self.rules.get(sid)
            if parent:
                found.append(parent)
            else:
                missing.append(sid)
        for name in groups:
            members = self.by_group.get(name)
            if members:
                found.extend(members)
            else:
                missing.append(f"group {name}")
        if missing:
            raise RuleSkipped("map", f"parent rule {', '.join(missing)} is not in the loaded rule files")
        merged: _Clause | None = None
        for parent in found:
            clause = self.effective(parent, stack)
            merged = clause if merged is None else merged.either(clause)
        return merged or _Clause()


class WazuhXmlLoader(RuleLoader):
    """Reads Wazuh rule files (``.xml``) with defusedxml; entities and DTDs are refused."""

    format = RuleFormat.WAZUH_XML
    suffixes = (".xml",)

    # Wazuh tag -> (GVA field, default pattern type). Repeated tags are alternatives of each other.
    TEXT_TAGS: ClassVar[dict[str, tuple[str, str]]] = {
        "match": ("message", "osmatch"),
        "regex": ("message", "osregex"),
        "program_name": ("program", "osmatch"),
        "user": ("user", "osmatch"),
        "url": ("url", "osmatch"),
        "id": ("id", "osmatch"),
        "status": ("status", "osmatch"),
        "protocol": ("protocol", "osmatch"),
        "action": ("action", "osmatch"),
    }
    IP_TAGS: ClassVar[dict[str, str]] = {"srcip": "src_ip", "dstip": "dst_ip"}
    # <same_*> tags: what a frequency rule groups its count by.
    SAME_TAGS: ClassVar[dict[str, str]] = {
        "same_source_ip": "src_ip",
        "same_srcip": "src_ip",
        "same_user": "user",
        "same_srcuser": "user",
        "same_id": "id",
        "same_url": "url",
        "same_protocol": "protocol",
        "same_action": "action",
    }
    # Tags that say nothing GVA needs, or that only matter to Wazuh's own alerting.
    HARMLESS: ClassVar[frozenset[str]] = frozenset(
        {"description", "info", "options", "mitre", "group", "category", "var"}
    )
    # <decoded_as> names a Wazuh decoder. These decoders are the program name itself, so they become a program test.
    PROGRAM_DECODERS: ClassVar[frozenset[str]] = frozenset({"sshd", "sudo", "su"})
    # Decoders whose whole job the rule's log source already does (a web access line is a web access line).
    LOGSOURCE_DECODERS: ClassVar[frozenset[str]] = frozenset({"web-accesslog"})
    PARENT_TAGS: ClassVar[frozenset[str]] = frozenset({"if_sid", "if_group", "if_matched_sid", "if_matched_group"})
    # Group name -> log source. The first group of a rule that appears here decides.
    LOGSOURCES: ClassVar[dict[str, LogSource]] = {
        "sshd": LogSource(product="linux", service="sshd"),
        "sudo": LogSource(product="linux", service="sudo"),
        "pam": LogSource(product="linux", service="auth"),
        "web": LogSource(category="webserver"),
        "web-log": LogSource(category="webserver"),
        "accesslog": LogSource(category="webserver"),
        "apache": LogSource(category="webserver"),
        "nginx": LogSource(category="webserver"),
        "firewall": LogSource(category="firewall"),
        "iptables": LogSource(category="firewall"),
        "syslog": LogSource(product="linux", service="syslog"),
    }
    DEFAULT_LOGSOURCE: ClassVar[LogSource] = LogSource(product="linux", service="syslog")
    SEVERITY_BANDS: ClassVar[tuple[tuple[int, Severity], ...]] = (
        (3, Severity.INFO),
        (6, Severity.LOW),
        (9, Severity.MEDIUM),
        (12, Severity.HIGH),
        (15, Severity.CRITICAL),
    )
    ID_PATTERN: ClassVar[re.Pattern[str]] = re.compile(r"^\d{1,9}$")
    NAME_PATTERN: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")

    # ---- entry points -------------------------------------------------------------------------

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        """Rules in one file. Parents defined in other files cannot be seen from here."""
        return self.parse_files([(where, text)], provenance)

    def sniff(self, text: str) -> bool:
        return "<rule" in text and "level=" in text

    def parse_files(self, files: list[tuple[str, str]], provenance: Provenance) -> LoadResult:
        """Parse several files as one set and resolve ``if_sid`` / ``if_group`` among all of them."""
        result = LoadResult()
        rules: dict[str, _WazuhRule] = {}
        for where, text in files:
            for rule in self._read_file(text, where, result, provenance.source_id):
                if rule.id in rules:
                    earlier = rules[rule.id].where
                    taken = f"rule id {rule.id} is already defined in {earlier}"
                    result.skip(where, "parse", taken, RuleSpec.full_id(provenance.source_id, rule.id))
                    continue
                rules[rule.id] = rule
        resolver = _Resolver(rules)
        for rule in rules.values():
            full_id = RuleSpec.full_id(provenance.source_id, rule.id)
            try:
                located = provenance.model_copy(update={"path": rule.where})
                result.rules.append(self._build(rule, resolver, located))
            except RuleSkipped as skip:
                result.skip(rule.where, skip.stage, skip.reason, full_id)
            except ValidationError as exc:
                result.skip(rule.where, "map", f"rule is not valid: {exc.errors()[0]['msg']}", full_id)
        return result

    # ---- reading the XML ----------------------------------------------------------------------

    def _read_file(self, text: str, where: str, result: LoadResult, source_id: str) -> list[_WazuhRule]:
        upper = text.upper()
        if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
            result.skip(where, "parse", "DTD and entity declarations are not allowed")
            return []
        body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
        try:
            root = SafeET.fromstring(f"<wazuh_rules>{body}</wazuh_rules>", forbid_dtd=True)
        except (SafeET.ParseError, DefusedXmlException, ValueError) as exc:
            result.skip(where, "parse", f"not readable XML ({type(exc).__name__})")
            return []
        variables = {v.get("name", ""): self._text(v) for v in root.iter("var") if v.get("name")}
        rules: list[_WazuhRule] = []
        for holder in [root, *root.findall("group")]:
            outer = self._names(holder.get("name", "")) if holder is not root else []
            for element in holder.findall("rule"):
                rule = self._read_rule(element, outer, variables, where, result, source_id)
                if rule is not None:
                    rules.append(rule)
        return rules

    def _read_rule(
        self,
        element: Element,
        outer: list[str],
        variables: dict[str, str],
        where: str,
        result: LoadResult,
        source_id: str,
    ) -> _WazuhRule | None:
        rule_id = element.get("id", "").strip()
        if not self.ID_PATTERN.match(rule_id):
            result.skip(where, "parse", f"rule id {rule_id[:40]!r} is not a number")
            return None
        try:
            level = int(element.get("level", ""))
        except ValueError:
            result.skip(where, "parse", "rule has no numeric level", RuleSpec.full_id(source_id, rule_id))
            return None
        rule = _WazuhRule(id=rule_id, where=where, level=level, attrs=dict(element.attrib), groups=list(outer))
        try:
            self._read_children(rule, element, variables)
        except _Unsupported as exc:
            rule.problem = str(exc)
        return rule

    def _read_children(self, rule: _WazuhRule, element: Element, variables: dict[str, str]) -> None:
        texts: dict[tuple[str, str, str], list[str]] = {}  # (tag, gva field, type) -> pattern texts
        for child in element:
            tag = child.tag
            text = self._substitute(self._text(child), variables)
            if tag == "description":
                rule.description = text
            elif tag == "group":
                rule.groups.extend(self._names(text))
            elif tag == "mitre":
                rule.mitre.extend(self._text(i) for i in child.findall("id") if self._text(i))
            elif tag == "info":
                if child.get("type") == "link" and re.match(r"(?i)^https?://", text):
                    rule.references.append(text)
            elif tag in self.PARENT_TAGS:
                getattr(rule, tag).extend(self._names(text, sep=","))
            elif tag in self.SAME_TAGS:
                rule.same.append(self.SAME_TAGS[tag])
            elif tag == "same_field":
                rule.same.append(self._field_name(text))
            elif tag == "decoded_as":
                self._read_decoder(texts, text, child)
            elif tag in self.TEXT_TAGS:
                gva_field, default = self.TEXT_TAGS[tag]
                self._add(texts, (tag, gva_field, child.get("type", default)), text, child)
            elif tag == "field":
                name = self._field_name(child.get("name", ""))
                self._add(texts, ("field", name, child.get("type", "osregex")), text, child)
            elif tag in self.IP_TAGS:
                self._add(texts, (tag, self.IP_TAGS[tag], "ip"), text, child)
            elif tag not in self.HARMLESS:
                raise _Unsupported(f"uses <{tag}>, which GVA cannot evaluate")
        rule.groups = list(dict.fromkeys(rule.groups))
        rule.own = self._own_clause(rule.id, texts)

    def _read_decoder(self, texts: dict[tuple[str, str, str], list[str]], name: str, child: Element) -> None:
        """A decoder GVA does not have would silently widen the rule to every line, so refuse it instead."""
        if name in self.PROGRAM_DECODERS:
            self._add(texts, ("decoded_as", "program", "osmatch"), "^" + name + "$", child)
        elif name not in self.LOGSOURCE_DECODERS:
            raise _Unsupported(f"needs the {name[:40]!r} decoder, which GVA does not have")

    @staticmethod
    def _add(
        texts: dict[tuple[str, str, str], list[str]], key: tuple[str, str, str], text: str, child: Element
    ) -> None:
        if child.get("negate", "no").lower() == "yes":
            raise _Unsupported(f"negated <{child.tag}>")
        # A trailing "|" only says "the next tag continues this one", which repeated tags already mean.
        texts.setdefault(key, []).append(text[:-1] if text.endswith("|") else text)

    def _own_clause(self, rule_id: str, texts: dict[tuple[str, str, str], list[str]]) -> _Clause:
        """Every tag of the rule is one AND term; each term is an OR over its alternatives."""
        selections: dict[str, dict[str, list[str]]] = {}
        terms: list[str] = []
        for (_tag, gva_field, kind), pieces in texts.items():
            names: list[str] = []
            if kind == "ip":
                grouped = self._ip_values(pieces)
            else:
                grouped = {}
                for piece in pieces:
                    for modifier, value in OsPattern.alternatives(piece, kind):
                        grouped.setdefault(modifier, []).append(value)
            for modifier, values in grouped.items():
                name = f"r{rule_id}_{len(selections)}"
                selections[name] = {f"{gva_field}|{modifier}" if modifier else gva_field: values}
                names.append(name)
            terms.append(names[0] if len(names) == 1 else "(" + " or ".join(names) + ")")
        return _Clause(selections, " and ".join(terms) if terms else None)

    @staticmethod
    def _ip_values(pieces: list[str]) -> dict[str, list[str]]:
        grouped: dict[str, list[str]] = {}
        for piece in pieces:
            value = piece.strip()
            if not value or value.startswith("!") or "," in value:
                raise _Unsupported("an IP condition that is negated, empty or a list")
            if "/" in value:
                try:
                    ipaddress.ip_network(value, strict=False)
                except ValueError:
                    raise _Unsupported(f"IP range {value[:40]!r} is not valid") from None
                grouped.setdefault("cidr", []).append(value)
            else:
                grouped.setdefault("", []).append(SigmaText.literal(value))
        return grouped

    # ---- building the RuleSpec ----------------------------------------------------------------

    def _build(self, rule: _WazuhRule, resolver: _Resolver, provenance: Provenance) -> RuleSpec:
        if rule.problem:
            raise RuleSkipped("map", rule.problem)
        if rule.level == 0:
            raise RuleSkipped("map", "level 0 is a silencing rule, not an alert")
        if not 0 <= rule.level <= 15:
            raise RuleSkipped("map", f"level {rule.level} is outside 0..15")
        severity = next(sev for top, sev in self.SEVERITY_BANDS if rule.level <= top)
        correlation = None
        if rule.is_frequency:
            clause = resolver.counted(rule)
            correlation = self._correlation(rule, severity)
        elif rule.has_matched_parent:
            raise RuleSkipped("map", "if_matched_sid / if_matched_group without frequency needs Wazuh's memory")
        else:
            clause = resolver.effective(rule)
        if clause.expr is None:
            raise RuleSkipped("map", "no condition GVA can evaluate (the rule depends on decoder output only)")
        tags = list(rule.groups)
        attack = list(dict.fromkeys(rule.mitre))
        tags.extend(f"attack.{technique.lower()}" for technique in attack)
        return RuleSpec(
            id=RuleSpec.full_id(provenance.source_id, rule.id),
            local_id=rule.id,
            title=(rule.description or f"Wazuh rule {rule.id}")[:300],
            description=rule.description[:4000],
            author=provenance.credit,
            level=severity,
            logsource=self._logsource(rule.groups),
            detection={**clause.selections, "condition": clause.expr},
            correlation=correlation,
            fieldmap="wazuh",
            tags=tags,
            attack=attack,
            references=rule.references,
            provenance=provenance,
        )

    def _correlation(self, rule: _WazuhRule, severity: Severity) -> Correlation:
        try:
            frequency = int(rule.attrs["frequency"])
            timeframe = int(rule.attrs.get("timeframe", ""))
        except ValueError:
            raise RuleSkipped("map", "frequency rule without a numeric frequency and timeframe") from None
        return Correlation(
            type=CorrelationType.EVENT_COUNT,
            group_by=list(dict.fromkeys(rule.same)),
            timespan_s=timeframe,
            bands={severity.name.lower(): frequency},
        )

    def _logsource(self, groups: list[str]) -> LogSource:
        # Table order decides, so "sshd" wins over the catch-all "syslog" whichever comes first in the XML.
        return next((source for name, source in self.LOGSOURCES.items() if name in groups), self.DEFAULT_LOGSOURCE)

    # ---- small helpers ------------------------------------------------------------------------

    @staticmethod
    def _text(element: Element) -> str:
        return "".join(element.itertext()).strip()

    @staticmethod
    def _names(text: str, sep: str = ",") -> list[str]:
        return [part.strip() for part in text.split(sep) if part.strip()]

    @staticmethod
    def _substitute(text: str, variables: dict[str, str]) -> str:
        """Fill in ``$name`` for variables declared with ``<var name="name">``; unknown ``$`` stays."""
        return re.sub(r"\$([A-Za-z_]\w*)", lambda m: variables.get(m.group(1), m.group(0)), text)

    def _field_name(self, name: str) -> str:
        name = name.strip()
        if not self.NAME_PATTERN.match(name):
            raise _Unsupported(f"field name {name[:40]!r} is not usable")
        return name
