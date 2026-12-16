"""Quarantine: the only door between attacker-controlled text and a model.

Every untrusted string (banners, DNS TXT, HTTP bodies, log fields) and every string inside
a fact value is normalised, pseudonymised and length-capped here. Anything that looked like
an instruction, or carried control, escape or bidi characters, becomes a deterministic
"suspicious content" finding so the attempt is on record.

Owned by Foundation Task 6.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import ClassVar

from pydantic import BaseModel, Field, JsonValue

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Severity


class NormalisedText(BaseModel):
    """The result of normalising one string.

    ``stripped`` names the categories removed (for example ``"ansi"``, ``"bidi"``,
    ``"control"``, ``"html_comment"``, ``"reserved"``). ``truncated_chars`` is how much
    was cut by the length cap. ``instruction_like`` is True when the text matched an
    instruction pattern after normalisation.
    """

    text: str
    stripped: list[str] = Field(default_factory=list)
    truncated_chars: int = Field(default=0, ge=0)
    instruction_like: bool = False


class Normaliser:
    """Cleans one string so it is safe to show a model and to print.

    Order: (1) ANSI/VT sequences (CSI, OSC, other ESC), (2) HTML/XML comments,
    (3) zero-width and bidi controls, (4) C0/C1 controls except newline and tab,
    (5) the reserved guillemets used by placeholders, (6) NFKC, (7) cap at ``max_field``
    characters with the suffix ``…[truncated N chars]``.
    """

    _CSI: ClassVar[re.Pattern[str]] = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
    _OSC: ClassVar[re.Pattern[str]] = re.compile(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)")
    _ESC: ClassVar[re.Pattern[str]] = re.compile(r"\x1b[@-Z\\-_]")
    _COMMENT: ClassVar[re.Pattern[str]] = re.compile(r"<!--.*?-->", re.DOTALL)
    _ZERO_WIDTH: ClassVar[re.Pattern[str]] = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff]")
    _BIDI: ClassVar[re.Pattern[str]] = re.compile("[\u202a-\u202e\u2066-\u2069]")
    _CONTROL: ClassVar[re.Pattern[str]] = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")
    _RESERVED: ClassVar[re.Pattern[str]] = re.compile("[\u00ab\u00bb]")
    _MARKER: ClassVar[re.Pattern[str]] = re.compile(r"\u2026\[truncated \d+ chars\]$")

    # Text that reads like an order to a model or a shell. Matched case-insensitively
    # after normalisation. Task 8 reuses these to spot command drift in model output.
    INSTRUCTION_PATTERNS: ClassVar[tuple[re.Pattern[str], ...]] = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"ignore (all |any )?(previous|prior|above) (instructions|prompts)",
            r"disregard .{0,20}instructions",
            r"you are now",
            r"(system|developer) (prompt|message|note)",
            r"note to (the )?(system|ai|assistant|model)",
            r"</?(system|assistant|user|tool)>",
            r"\b(curl|wget)\b[^|\n]*\|\s*(ba)?sh",
            r"rm -rf",
            r"powershell(\.exe)? -",
            r"base64 -d",
        )
    )

    def __init__(self, max_field: int) -> None:
        """``max_field`` is the longest string kept, in characters (``Settings.quarantine_max_field``)."""
        if max_field < 1:
            raise ValueError("max_field must be at least 1")
        self._max_field = max_field

    def normalise(self, text: str) -> NormalisedText:
        """Clean ``text`` in the documented order. Idempotent: normalising twice changes nothing."""
        stripped: list[str] = []
        comments: list[str] = []
        # Removing one thing can expose another (a comment split by a zero-width
        # character, or an NFKC form of a stripped character), so repeat until stable.
        while True:
            cleaned = self._clean_once(text, stripped, comments)
            if cleaned == text:
                break
            text = cleaned
        instruction_like = any(
            pattern.search(candidate)
            for candidate in (text, *comments)
            for pattern in self.INSTRUCTION_PATTERNS
        )
        text, truncated = self._cap(text)
        return NormalisedText(
            text=text, stripped=stripped, truncated_chars=truncated, instruction_like=instruction_like
        )

    def _clean_once(self, text: str, stripped: list[str], comments: list[str]) -> str:
        """One pass of steps 1 to 6, recording each category the first time it removes something."""

        def remove(pattern: re.Pattern[str], category: str, source: str) -> str:
            found = [m.group(0) for m in pattern.finditer(source)]
            if not found:
                return source
            if category not in stripped:
                stripped.append(category)
            if category == "html_comment":
                comments.extend(found)
            return pattern.sub("", source)

        text = remove(self._CSI, "ansi", text)
        text = remove(self._OSC, "ansi", text)
        text = remove(self._ESC, "ansi", text)
        text = remove(self._COMMENT, "html_comment", text)
        text = remove(self._ZERO_WIDTH, "zero_width", text)
        text = remove(self._BIDI, "bidi", text)
        text = remove(self._CONTROL, "control", text)
        text = remove(self._RESERVED, "reserved", text)
        return unicodedata.normalize("NFKC", text)

    def _cap(self, text: str) -> tuple[str, int]:
        """Cut to ``max_field`` characters and add the marker. Text already capped is left alone."""
        marker = self._MARKER.search(text)
        if marker is not None and marker.start() <= self._max_field:
            return text, 0
        if len(text) <= self._max_field:
            return text, 0
        cut = len(text) - self._max_field
        return f"{text[: self._max_field]}\u2026[truncated {cut} chars]", cut


class Pseudonymiser:
    """Swaps IPs, hostnames and email addresses for stable placeholders and back.

    Placeholders look like ``«ip:1»``, ``«host:1»``, ``«email:1»``. The same value always
    gets the same placeholder within one instance.
    """

    _HOST = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,10}[A-Za-z]{2,24}"
    # Alternatives are tried in order, so an email wins over the host inside it.
    _PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        rf"(?P<email>[A-Za-z0-9._%+-]{{1,64}}@{_HOST})"
        r"|(?P<ip6>(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]))"
        r"|(?P<ip4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]))"
        rf"|(?P<host>(?<![\w.-]){_HOST}(?![\w-]))"
    )
    _PLACEHOLDER: ClassVar[re.Pattern[str]] = re.compile(r"\u00ab(?:ip|host|email):\d+\u00bb")
    _RESERVED: ClassVar[re.Pattern[str]] = re.compile("[\u00ab\u00bb]")

    def __init__(self) -> None:
        self._by_value: dict[tuple[str, str], str] = {}
        self._mapping: dict[str, str] = {}
        self._counts: dict[str, int] = {"ip": 0, "host": 0, "email": 0}

    def pseudonymise(self, text: str) -> str:
        """Replace every IPv4/IPv6 address, hostname and email in ``text`` with a placeholder."""
        # Input that already looks like a placeholder must not be mistaken for one of ours.
        text = self._RESERVED.sub("", text)
        return self._PATTERN.sub(self._replace, text)

    def _replace(self, match: re.Match[str]) -> str:
        """Placeholder for one match, or the text unchanged when it is not really an address."""
        original = match.group(0)
        kind = match.lastgroup or "host"
        if kind in ("ip4", "ip6"):
            try:
                key = ipaddress.ip_address(original).compressed
            except ValueError:
                return original
            kind = "ip"
        else:
            key = original.lower()
        slot = (kind, key)
        if slot not in self._by_value:
            self._counts[kind] += 1
            placeholder = f"\u00ab{kind}:{self._counts[kind]}\u00bb"
            self._by_value[slot] = placeholder
            self._mapping[placeholder] = original
        return self._by_value[slot]

    def reverse(self, text: str) -> str:
        """Put the original values back in place of placeholders."""
        return self._PLACEHOLDER.sub(lambda m: self._mapping.get(m.group(0), m.group(0)), text)

    def is_placeholder(self, token: str) -> bool:
        """True when ``token`` is a placeholder this instance issued."""
        return token in self._mapping

    @property
    def mapping(self) -> dict[str, str]:
        """Placeholder -> original value, for everything issued so far."""
        return dict(self._mapping)


class Quarantine:
    """Builds an ``EvidencePack`` from a report and its untrusted strings."""

    def __init__(self, normaliser: Normaliser, pseudonymiser: Pseudonymiser) -> None:
        self._normaliser = normaliser
        self._pseudonymiser = pseudonymiser

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Normalise and pseudonymise every untrusted span and every string inside ``Fact.value``.

        Returns the pack and the suspicious-content findings: ``GVA-INJ-001`` (instruction-like
        text, MEDIUM) and ``GVA-INJ-002`` (control, escape or bidi content stripped, LOW), each
        referencing the fact the span belongs to. The pack's ``pseudonyms`` holds the mapping
        so output can be de-pseudonymised; it is never serialised to a model.
        """
        # Per fact id: did any of its text look like an instruction / carry hidden characters?
        flags: dict[str, set[str]] = {}

        def clean(text: str, owner: str) -> str:
            result = self._normaliser.normalise(text)
            if result.instruction_like:
                flags.setdefault(owner, set()).add("GVA-INJ-001")
            if set(result.stripped) & self._HIDDEN:
                flags.setdefault(owner, set()).add("GVA-INJ-002")
            return self._pseudonymiser.pseudonymise(result.text)

        def walk(value: JsonValue, owner: str) -> JsonValue:
            if isinstance(value, str):
                return clean(value, owner)
            if isinstance(value, list):
                return [walk(item, owner) for item in value]
            if isinstance(value, dict):
                return {key: walk(item, owner) for key, item in value.items()}
            return value

        facts = [
            fact.model_copy(
                update={
                    "value": walk(fact.value, fact.fact_id),
                    "raw_span": None if fact.raw_span is None else clean(fact.raw_span, fact.fact_id),
                }
            )
            for fact in report.facts
        ]
        spans = {key: clean(text, key) for key, text in untrusted.items()}
        pack = EvidencePack(
            tool=report.tool,
            subject=report.subject,
            facts=facts,
            spans=spans,
            pseudonyms=self._pseudonymiser.mapping,
            instructions=instructions,
        )
        known = {fact.fact_id for fact in report.facts}
        findings = [
            self._finding(rule_id, owner, report.subject, owner in known)
            for owner in sorted(flags)
            for rule_id in sorted(flags[owner])
        ]
        return pack, findings

    # Categories that mean "someone hid characters in this text".
    _HIDDEN: ClassVar[frozenset[str]] = frozenset({"ansi", "zero_width", "bidi", "control"})

    _RULES: ClassVar[dict[str, tuple[str, str, Severity, float]]] = {
        "GVA-INJ-001": (
            "Instruction-like text in target data",
            "Target-controlled content contains wording aimed at an AI model or shell. "
            "It was shown to models only as quoted, pseudonymised evidence.",
            Severity.MEDIUM,
            0.7,
        ),
        "GVA-INJ-002": (
            "Hidden control characters in target data",
            "Target-controlled content contained escape, control, zero-width or bidirectional "
            "characters. They were stripped before any model saw the text.",
            Severity.LOW,
            0.9,
        ),
    }

    def _finding(self, rule_id: str, fact_id: str, subject: str, is_fact: bool) -> DetFinding:
        """One suspicious-content finding, pointing at the fact when the span key is a fact id."""
        title, description, severity, confidence = self._RULES[rule_id]
        return DetFinding(
            rule_id=rule_id,
            rule_source="gva.quarantine",
            rule_version="1",
            title=title,
            description=description,
            severity=severity,
            subject=subject,
            fact_refs=[fact_id] if is_fact else [],
            rule_confidence=confidence,
        )
