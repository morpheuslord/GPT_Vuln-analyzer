"""ModSecurity loader: OWASP Core Rule Set ``SecRule`` lines, for web access logs.

A web access log carries the request line, the method and the user agent, and no bodies, cookies or
other headers. So only the rule parts that look at those can run. Each ``SecRule`` becomes a Sigma
detection over the ``webserver`` taxonomy (``cs-uri-stem``, ``cs-uri-query``, ``cs-method``,
``c-useragent``, and ``cs-uri-decoded`` where the rule url-decodes first). Anything else is skipped
with the reason, never guessed at.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import ClassVar

from pydantic import ValidationError

from gva.core.evidence import Severity
from gva.rules.loaders.base import RuleLoader
from gva.rules.loaders.literals import SigmaText
from gva.rules.model import LoadResult, LogSource, Provenance, RuleFormat, RuleSkipped, RuleSpec

__all__ = ["ModSecurityLoader"]

Action = tuple[str, str]


@dataclass
class SecRuleLine:
    """One ``SecRule`` directive, split into its three parts."""

    line: int
    variables: list[str]
    operator: str
    actions: list[Action]

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.actions if key == name]

    def has(self, name: str) -> bool:
        return any(key == name for key, _ in self.actions)


@dataclass
class Condition:
    """What one rule line asks of one request: some fields matching (or not matching) a value."""

    detection: dict | list[dict]
    negated: bool
    dropped: list[str] = field(default_factory=list)


class ModSecurityLoader(RuleLoader):
    format = RuleFormat.MODSECURITY
    suffixes = (".conf",)

    MAX_REGEX = 20_000
    MAX_TAGS = 50
    MAX_WORDS = 5_000

    # ModSecurity variable -> the web taxonomy fields that carry the same text in an access log.
    VARIABLES: ClassVar[dict[str, tuple[str, ...]]] = {
        "REQUEST_URI": ("cs-uri-stem", "cs-uri-query"),
        "REQUEST_URI_RAW": ("cs-uri-stem", "cs-uri-query"),
        "REQUEST_FILENAME": ("cs-uri-stem",),
        "REQUEST_BASENAME": ("cs-uri-stem",),
        "ARGS": ("cs-uri-query",),
        "ARGS_NAMES": ("cs-uri-query",),
        "ARGS_GET": ("cs-uri-query",),
        "ARGS_GET_NAMES": ("cs-uri-query",),
        "QUERY_STRING": ("cs-uri-query",),
        "REQUEST_METHOD": ("cs-method",),
    }
    USER_AGENT = ("REQUEST_HEADERS", "user-agent")
    URI_FIELDS: ClassVar[frozenset[str]] = frozenset({"cs-uri-stem", "cs-uri-query"})
    DECODED = "cs-uri-decoded"

    # Operator -> Sigma modifier ("" means an exact match). Lists of words are "any of".
    OPERATORS: ClassVar[dict[str, str]] = {
        "rx": "re",
        "pm": "contains",
        "contains": "contains",
        "beginswith": "startswith",
        "endswith": "endswith",
        "streq": "",
        "within": "",
    }
    WORD_OPERATORS: ClassVar[frozenset[str]] = frozenset({"pm", "within"})
    SEVERITIES: ClassVar[dict[str, Severity]] = {
        "emergency": Severity.CRITICAL,
        "alert": Severity.CRITICAL,
        "critical": Severity.CRITICAL,
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "notice": Severity.LOW,
        "info": Severity.INFO,
        "debug": Severity.INFO,
    }
    URL_DECODES: ClassVar[frozenset[str]] = frozenset({"urldecode", "urldecodeuni"})
    # Regex constructs RE2 (the DuckDB engine) cannot run.
    UNSUPPORTED_ESCAPES = "gGkKRXZhH"
    UNSUPPORTED_GROUPS: ClassVar[dict[str, str]] = {
        "=": "lookahead",
        "!": "lookahead",
        ">": "atomic group",
        "|": "branch reset",
        "#": "inline comment",
        "R": "recursion",
        "&": "named recursion",
        "'": "quoted group name",
        "(": "conditional",
    }

    def sniff(self, text: str) -> bool:
        return "secrule" in text.lower()

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        result = LoadResult()
        chain: list[SecRuleLine] = []
        failure: RuleSkipped | None = None
        start = 0
        for line_no, logical in self._logical_lines(text):
            if not re.match(r"secrule\s", logical, re.IGNORECASE):
                continue  # SecAction, SecMarker, SecRuleEngine ... are configuration, not detections
            start = start if chain or failure else line_no
            try:
                rule_line = self._parse_line(line_no, logical)
                chain.append(rule_line)
                more = rule_line.has("chain")
            except RuleSkipped as exc:
                # An unreadable line spoils its rule; if it was a chain link, swallow the rest of the chain.
                failure = failure or exc
                more = re.search(r"\bchain\b", logical) is not None
            if more:
                continue
            self._finish(result, chain, failure, f"{where}:{start}", provenance)
            chain, failure = [], None
        if chain or failure:
            reason = "a chain starts here but never ends"
            result.skip(f"{where}:{start}", "parse", reason, self._rule_id(chain, provenance))
        return result

    # -- reading the file -------------------------------------------------------------------------

    @staticmethod
    def _logical_lines(text: str) -> list[tuple[int, str]]:
        """Directives with ``\\`` continuations joined, each with the line it starts on."""
        lines: list[tuple[int, str]] = []
        parts: list[str] = []
        start = 0
        for number, raw in enumerate(text.splitlines(), start=1):
            piece = raw.rstrip().lstrip()
            if not parts:
                if not piece or piece.startswith("#"):
                    continue
                start = number
            if piece.endswith("\\"):
                parts.append(piece[:-1])
                continue
            parts.append(piece)
            lines.append((start, "".join(parts)))
            parts = []
        if parts:
            lines.append((start, "".join(parts)))
        return lines

    @staticmethod
    def _tokens(line: str) -> list[str]:
        """Split on spaces, honouring quotes; ``\\"`` inside double quotes is a plain quote."""
        tokens: list[str] = []
        i, n = 0, len(line)
        while i < n:
            ch = line[i]
            if ch.isspace():
                i += 1
            elif ch in "\"'":
                buffer: list[str] = []
                i += 1
                while i < n and line[i] != ch:
                    if line[i] == "\\" and i + 1 < n and line[i + 1] == ch:
                        buffer.append(ch)
                        i += 2
                    else:
                        buffer.append(line[i])
                        i += 1
                if i >= n:
                    raise RuleSkipped("parse", "unterminated quoted string")
                tokens.append("".join(buffer))
                i += 1
            else:
                j = i
                while j < n and not line[j].isspace():
                    j += 1
                tokens.append(line[i:j])
                i = j
        return tokens

    @staticmethod
    def _actions(text: str) -> list[Action]:
        """``id:1,t:none,msg:'a, b'`` -> [("id", "1"), ("t", "none"), ("msg", "a, b")]."""
        pieces: list[str] = []
        buffer: list[str] = []
        quoted = False
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "\\" and i + 1 < len(text) and text[i + 1] == "'":
                buffer.append("'")
                i += 2
                continue
            if ch == "'":
                quoted = not quoted
            elif ch == "," and not quoted:
                pieces.append("".join(buffer))
                buffer = []
            else:
                buffer.append(ch)
            i += 1
        pieces.append("".join(buffer))
        actions: list[Action] = []
        for piece in pieces:
            name, _, value = piece.strip().partition(":")
            if name.strip():
                actions.append((name.strip().lower(), value.strip()))
        return actions

    def _parse_line(self, line_no: int, logical: str) -> SecRuleLine:
        tokens = self._tokens(logical)
        if len(tokens) < 3:
            raise RuleSkipped("parse", "a SecRule needs variables and an operator")
        if len(tokens) > 4:
            raise RuleSkipped("parse", "a SecRule has more than three arguments")
        actions = self._actions(tokens[3]) if len(tokens) == 4 else []
        return SecRuleLine(line_no, tokens[1].split("|"), tokens[2], actions)

    # -- one rule ----------------------------------------------------------------------------------

    @staticmethod
    def _rule_id(chain: list[SecRuleLine], provenance: Provenance) -> str | None:
        ids = chain[0].values("id") if chain else []
        return RuleSpec.full_id(provenance.source_id, ids[0]) if ids else None

    def _finish(
        self,
        result: LoadResult,
        chain: list[SecRuleLine],
        failure: RuleSkipped | None,
        at: str,
        provenance: Provenance,
    ) -> None:
        rule_id = self._rule_id(chain, provenance)
        try:
            if failure is not None:
                raise failure
            result.rules.append(self._build(chain, provenance))
        except RuleSkipped as exc:
            result.skip(at, exc.stage, exc.reason, rule_id)
        except (ValidationError, ValueError) as exc:
            result.skip(at, "map", f"not a usable rule ({type(exc).__name__})", rule_id)

    def _build(self, chain: list[SecRuleLine], provenance: Provenance) -> RuleSpec:
        head = chain[0]
        ids = head.values("id")
        if not ids or not ids[0]:
            raise RuleSkipped("parse", "the rule has no id")
        if head.has("ctl") or any(self._is_gate(link) for link in chain):
            raise RuleSkipped("map", "control rule (paranoia gate or exclusion), not a detection")
        msgs = head.values("msg")
        if not msgs or not msgs[0]:
            raise RuleSkipped("map", "no msg action, so this is a control rule rather than a detection")
        selections: dict[str, object] = {}
        names: list[str] = []
        dropped: list[str] = []
        for index, link in enumerate(chain, start=1):
            condition = self._condition(link)
            name = "selection" if len(chain) == 1 else f"link_{index}"
            selections[name] = condition.detection
            names.append(f"not {name}" if condition.negated else name)
            dropped.extend(condition.dropped)
        detection = {**selections, "condition": " and ".join(names)}
        note = ""
        if dropped:
            unchecked = ", ".join(dict.fromkeys(dropped))
            note = f" Only the URL, query, method and user agent are checked here; not checked: {unchecked}."
        local_id = ids[0]
        tags = [tag for tag in head.values("tag") if tag][: self.MAX_TAGS]
        return RuleSpec(
            id=RuleSpec.full_id(provenance.source_id, local_id),
            local_id=local_id,
            title=msgs[0][:300],
            description=(msgs[0].rstrip(".") + "." + note)[:4000],
            author=provenance.credit[:500],
            level=self._level(head),
            logsource=LogSource(category="webserver"),
            detection=detection,
            tags=tags,
            provenance=provenance,
        )

    @staticmethod
    def _is_gate(link: SecRuleLine) -> bool:
        return any(variable.upper().startswith("TX:") for variable in link.variables) and (
            link.has("skipafter") or link.has("skip")
        )

    def _level(self, head: SecRuleLine) -> Severity:
        values = head.values("severity")
        if not values:
            return Severity.MEDIUM
        word = values[0].strip().strip("'").lower()
        names = list(self.SEVERITIES)  # ModSecurity's numeric severities 0..7 follow this order
        if word.isdigit() and int(word) < len(names):
            word = names[int(word)]
        return self.SEVERITIES.get(word, Severity.MEDIUM)

    # -- one rule line -> a detection ---------------------------------------------------------------

    def _condition(self, link: SecRuleLine) -> Condition:
        lowercase, decode = self._transformations(link)
        fields, dropped = self._fields(link)
        operator = link.operator.strip()
        negated = operator.startswith("!")
        if negated:
            operator = operator[1:].lstrip()
        if operator.startswith("@"):
            named = re.match(r"@(\w+)\s*(.*)", operator, re.DOTALL)
            if named is None:
                raise RuleSkipped("parse", "malformed operator")
            name, argument = named.group(1).lower(), named.group(2).strip()
        else:
            name, argument = "rx", operator
        if name not in self.OPERATORS:
            raise RuleSkipped("map", f"operator @{name} is not supported")
        if "%{" in argument:
            raise RuleSkipped("map", "the operator argument uses a ModSecurity variable expansion")
        if decode:
            fields = list(dict.fromkeys(self.DECODED if f in self.URI_FIELDS else f for f in fields))
        if negated and len(fields) > 1:
            raise RuleSkipped("map", "a negated operator over several variables cannot be expressed")
        value = self._value(name, argument, lowercase)
        modifier = self.OPERATORS[name]
        key_suffix = f"|{modifier}" if modifier else ""
        maps = [{f"{name_}{key_suffix}": value} for name_ in fields]
        return Condition(maps[0] if len(maps) == 1 else maps, negated, dropped)

    def _transformations(self, link: SecRuleLine) -> tuple[bool, bool]:
        """(lowercase, url-decode) after applying the ``t:`` actions in order; others are refused."""
        lowercase = decode = False
        for name in link.values("t"):
            key = name.lower()
            if key == "none":
                lowercase = decode = False
            elif key == "lowercase":
                lowercase = True
            elif key in self.URL_DECODES:
                decode = True
            else:
                raise RuleSkipped("map", f"transformation t:{name} is not supported")
        return lowercase, decode

    def _fields(self, link: SecRuleLine) -> tuple[list[str], list[str]]:
        """Taxonomy fields for the variables, and the variables a web log cannot supply."""
        fields: list[str] = []
        dropped: list[str] = []
        for variable in link.variables:
            variable = variable.strip()
            if not variable:
                continue
            if variable.startswith(("!", "&")):
                raise RuleSkipped("map", f"variable {variable} (exclusion or count) is not supported")
            base, _, selector = variable.partition(":")
            key = base.upper()
            if (key, selector.lower()) == self.USER_AGENT:
                fields.append("c-useragent")
            elif key in self.VARIABLES and not selector:
                fields.extend(self.VARIABLES[key])
            else:
                dropped.append(variable)
        if not fields:
            raise RuleSkipped("map", "no variable that a web access log carries")
        return list(dict.fromkeys(fields)), dropped

    def _value(self, name: str, argument: str, lowercase: bool) -> str | list[str]:
        if not argument:
            raise RuleSkipped("map", f"operator @{name} has no argument")
        if name == "rx":
            problem = self._regex_problem(argument)
            if problem:
                raise RuleSkipped("map", f"regex is not RE2-compatible: {problem}")
            if lowercase and not argument.startswith("(?i)"):
                return "(?i)" + argument
            return argument
        if name in self.WORD_OPERATORS:
            words = argument.split()
            if len(words) > self.MAX_WORDS:
                raise RuleSkipped("map", f"more than {self.MAX_WORDS} words in one operator")
            return [SigmaText.literal(word) for word in words]
        return SigmaText.literal(argument)

    @classmethod
    def _regex_problem(cls, pattern: str) -> str | None:
        """Why RE2 cannot run ``pattern`` (lookarounds, backreferences, possessives ...), or None."""
        if len(pattern) > cls.MAX_REGEX:
            return f"longer than {cls.MAX_REGEX} characters"
        i, n = 0, len(pattern)
        in_class = False
        while i < n:
            ch = pattern[i]
            nxt = pattern[i + 1] if i + 1 < n else ""
            if ch == "\\":
                if not in_class:
                    if nxt.isdigit() and nxt != "0":
                        return "backreference"
                    if nxt and nxt in cls.UNSUPPORTED_ESCAPES:
                        return f"escape \\{nxt}"
                i += 2
                continue
            if in_class:
                in_class = ch != "]"
            elif ch == "[":
                in_class = True
                if nxt == "^":
                    i += 1
                if pattern[i + 1 : i + 2] == "]":
                    i += 1
            elif ch == "(" and nxt == "?":
                group = pattern[i + 2 : i + 4]
                if group[:1] in cls.UNSUPPORTED_GROUPS:
                    return cls.UNSUPPORTED_GROUPS[group[:1]]
                if group[:1] == "<" and group[1:2] in ("=", "!"):
                    return "lookbehind"
                if group[:1] == "P" and group[1:2] in ("=", ">"):
                    return "named backreference or recursion"
                if group[:1].isdigit() or group[:1] == "+":
                    return "recursion"
            elif ch in "*+?" and nxt == "+":
                return "possessive quantifier"
            i += 1
        return None
