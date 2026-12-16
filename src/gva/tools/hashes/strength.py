"""Password strength: blocklist, zxcvbn estimate and the NIST SP 800-63B-4 password rules.

These classes only ever see a plaintext password for the moment they rate it. Their results
carry derived numbers and fixed rule text, never the password or any fragment of it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from importlib import resources
from pathlib import Path

from pydantic import BaseModel
from zxcvbn import zxcvbn

from gva.core.evidence import Severity
from gva.errors import ConfigError

ZXCVBN_MAX_CHARS = 72  # zxcvbn slows down sharply on long input, and 72 characters is far past "strong"
MAX_CONTEXT_WORDS = 20
MAX_EXTRA_BLOCKLIST = 20_000_000


class Blocklist:
    """Commonly used passwords, compared case-insensitively."""

    def __init__(self, words: Iterable[str]) -> None:
        self._words = {w.strip().casefold() for w in words if w.strip() and not w.startswith("#")}

    @classmethod
    def load(cls, extra: Path | None = None) -> Blocklist:
        """The built-in list, plus a user file (for example an offline breach corpus) when given."""
        builtin = resources.files("gva").joinpath("data", "passwords", "blocklist.txt").read_text(encoding="utf-8")
        blocklist = cls(builtin.splitlines())
        if extra is not None:
            if not extra.is_file():
                raise ConfigError(f"blocklist file not found: {extra.name}")
            with extra.open(encoding="utf-8", errors="replace") as handle:
                for count, line in enumerate(handle, start=1):
                    if count > MAX_EXTRA_BLOCKLIST:
                        raise ConfigError(f"blocklist file has more than {MAX_EXTRA_BLOCKLIST} lines")
                    blocklist._words.add(line.strip().casefold())
            blocklist._words.discard("")
        return blocklist

    def __contains__(self, password: object) -> bool:
        return isinstance(password, str) and password.strip().casefold() in self._words

    def __len__(self) -> int:
        return len(self._words)


class StrengthFeatures(BaseModel):
    """Derived numbers about one password. Contains no part of the password."""

    score: int
    guesses_log10: float
    length: int
    warning: str = ""


class StrengthEstimator:
    """Wraps zxcvbn and keeps only the derived numbers."""

    def estimate(self, password: str, context: Sequence[str] = ()) -> StrengthFeatures:
        words = [c[:64] for c in context if c][:MAX_CONTEXT_WORDS]
        result = zxcvbn(password[:ZXCVBN_MAX_CHARS], user_inputs=words)
        return StrengthFeatures(
            score=int(result["score"]),
            guesses_log10=round(float(result["guesses_log10"]), 2),
            length=len(password),
            warning=str(result.get("feedback", {}).get("warning", "")),
        )


class NistViolation(BaseModel):
    rule_id: str
    severity: Severity
    reason: str


class NistPolicy:
    """The password checks of NIST SP 800-63B-4: minimum length, blocklist, no context words.

    The standard sets a longer minimum for passwords used alone than for passwords used as one
    factor of several. Both numbers are parameters so they can follow the published text.
    Composition rules (mandatory symbols and so on) are deliberately not required.
    """

    def __init__(self, single_factor_min: int = 15, mfa_min: int = 8, mfa: bool = False) -> None:
        self.minimum = mfa_min if mfa else single_factor_min

    def check(self, password: str, blocklist: Blocklist, context: Sequence[str] = ()) -> list[NistViolation]:
        found: list[NistViolation] = []
        if len(password) < self.minimum:
            found.append(
                NistViolation(rule_id="GVA-PW-001", severity=Severity.MEDIUM,
                              reason=f"shorter than the {self.minimum} characters NIST SP 800-63B-4 asks for here")
            )  # fmt: skip
        if password in blocklist:
            found.append(
                NistViolation(rule_id="GVA-PW-002", severity=Severity.HIGH,
                              reason="appears on the list of commonly used passwords")
            )  # fmt: skip
        folded = password.casefold()
        if any(len(word) >= 3 and word.casefold() in folded for word in context):
            found.append(
                NistViolation(rule_id="GVA-PW-003", severity=Severity.MEDIUM,
                              reason="contains the account name or another context-specific word")
            )  # fmt: skip
        return found
