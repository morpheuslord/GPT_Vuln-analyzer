"""Quarantine: the only door between attacker-controlled text and a model.

Every untrusted string (banners, DNS TXT, HTTP bodies, log fields) and every string inside
a fact value is normalised, pseudonymised and length-capped here. Anything that looked like
an instruction, or carried control, escape or bidi characters, becomes a deterministic
"suspicious content" finding so the attempt is on record.

Owned by Foundation Task 6. ``NormalisedText`` and the instruction patterns are complete;
the classes raise ``NotImplementedError`` until Task 6 fills them in.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, ClassVar

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack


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
        raise NotImplementedError("Task 6")

    def normalise(self, text: str) -> NormalisedText:
        """Clean ``text`` in the documented order. Idempotent: normalising twice changes nothing."""
        raise NotImplementedError("Task 6")


class Pseudonymiser:
    """Swaps IPs, hostnames and email addresses for stable placeholders and back.

    Placeholders look like ``«ip:1»``, ``«host:1»``, ``«email:1»``. The same value always
    gets the same placeholder within one instance.
    """

    def pseudonymise(self, text: str) -> str:
        """Replace every IPv4/IPv6 address, hostname and email in ``text`` with a placeholder."""
        raise NotImplementedError("Task 6")

    def reverse(self, text: str) -> str:
        """Put the original values back in place of placeholders."""
        raise NotImplementedError("Task 6")

    def is_placeholder(self, token: str) -> bool:
        """True when ``token`` is a placeholder this instance issued."""
        raise NotImplementedError("Task 6")

    @property
    def mapping(self) -> dict[str, str]:
        """Placeholder -> original value, for everything issued so far."""
        raise NotImplementedError("Task 6")


class Quarantine:
    """Builds an ``EvidencePack`` from a report and its untrusted strings."""

    def __init__(self, normaliser: Normaliser, pseudonymiser: Pseudonymiser) -> None:
        raise NotImplementedError("Task 6")

    def build(
        self, report: DeterministicReport, untrusted: dict[str, str], instructions: str
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Normalise and pseudonymise every untrusted span and every string inside ``Fact.value``.

        Returns the pack and the suspicious-content findings: ``GVA-INJ-001`` (instruction-like
        text, MEDIUM) and ``GVA-INJ-002`` (control, escape or bidi content stripped, LOW), each
        referencing the fact the span belongs to. The pack's ``pseudonyms`` holds the mapping
        so output can be de-pseudonymised; it is never serialised to a model.
        """
        raise NotImplementedError("Task 6")
