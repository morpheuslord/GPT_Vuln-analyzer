"""What is wrong with a hashing scheme or its cost settings.

Cost floors follow the OWASP Password Storage Cheat Sheet. They are policy numbers that can
age, so every finding states the floor it compared against.
"""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.tools.hashes.identify import HashCandidate

MIGRATE = "Migrate to argon2id (at least m=19 MiB, t=2, p=1) with a unique salt per user and rehash at next login."


class WeakAssessment(BaseModel):
    """One weakness of a scheme: the GVA rule, how bad it is and why, in fixed text."""

    rule_id: str
    severity: Severity
    reason: str
    remediation: str = MIGRATE


class SchemeCatalog:
    """Maps a ``HashCandidate`` to the weaknesses it carries."""

    FAST = frozenset(
        {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512", "ntlm", "mysql5", "mysql323"}
        | {"ldap-md5", "ldap-sha1", "ldap-sha256", "ldap-sha512", "django-md5", "django-sha1"}
    )
    LEGACY: ClassVar[dict[str, Severity]] = {
        "md5crypt": Severity.HIGH, "apr1": Severity.HIGH, "descrypt": Severity.HIGH, "lm": Severity.CRITICAL,
        "mysql323": Severity.HIGH, "phpass": Severity.MEDIUM, "sha512crypt": Severity.LOW, "sha256crypt": Severity.LOW,
    }  # fmt: skip
    PBKDF2_FLOOR: ClassVar[dict[str, int]] = {
        "pbkdf2-sha1": 1_300_000,
        "pbkdf2-sha256": 600_000,
        "pbkdf2-sha512": 210_000,
    }
    # (memory in KiB, iterations) pairs that OWASP lists as equivalent for argon2.
    ARGON2_FLOORS = ((19_456, 2), (46_080, 1), (12_288, 3), (9_216, 4), (7_168, 5))
    SHA_CRYPT_FLOOR = 100_000  # a GVA heuristic: OWASP gives no figure for SHA-crypt
    BCRYPT_FLOOR = 10
    # Schemes with a cost factor the operator can raise. Everything else fails the NIST
    # SP 800-63B-4 ask for "a salt and a cost factor", whatever else is wrong with it.
    TUNABLE = frozenset(
        {"bcrypt", "argon2id", "argon2i", "argon2d", "scrypt", "scrypt-crypt", "yescrypt", "sha512crypt",
         "sha256crypt", "phpass", "pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512"}
    )  # fmt: skip

    def assess(self, candidate: HashCandidate) -> list[WeakAssessment]:
        """Every weakness of this scheme and its parameters; an empty list means none found."""
        scheme = candidate.scheme
        found: list[WeakAssessment] = []
        if candidate.params_invalid:
            found.append(
                WeakAssessment(
                    rule_id="GVA-HASH-006", severity=Severity.LOW,
                    reason=f"{scheme} cost parameters are malformed or implausible, so the hash may not verify.",
                    remediation="Check how this hash was produced and rehash with valid parameters.",
                )
            )  # fmt: skip
        if scheme in self.FAST:
            found.append(self._fast(scheme))
        if candidate.salted is False:
            found.append(
                WeakAssessment(
                    rule_id="GVA-HASH-002", severity=Severity.HIGH,
                    reason=f"{scheme} is stored without a salt: equal passwords give equal hashes and "
                    "precomputed tables apply. NIST SP 800-63B-4 requires a salt of at least 32 bits.",
                )
            )  # fmt: skip
        if scheme in self.LEGACY:
            found.append(
                WeakAssessment(
                    rule_id="GVA-HASH-004", severity=self.LEGACY[scheme],
                    reason=f"{scheme} is a legacy scheme that is cheap to attack or limits password length.",
                )
            )  # fmt: skip
        if scheme not in self.TUNABLE:
            found.append(
                WeakAssessment(
                    rule_id="GVA-HASH-005", severity=Severity.LOW,
                    reason=f"{scheme} has no adjustable cost factor. NIST SP 800-63B-4 asks for a salted password "
                    "hashing scheme with a cost factor set as high as practical.",
                )
            )  # fmt: skip
        if not candidate.params_invalid:
            cost = self._cost(candidate)
            if cost:
                found.append(cost)
        return found

    @staticmethod
    def _fast(scheme: str) -> WeakAssessment:
        return WeakAssessment(
            rule_id="GVA-HASH-001",
            severity=Severity.HIGH,
            reason=f"{scheme} is a fast general-purpose hash; modern GPUs test billions of guesses per second.",
        )

    def _cost(self, c: HashCandidate) -> WeakAssessment | None:
        p, low = c.params, None
        if c.scheme == "bcrypt" and p["cost"] < self.BCRYPT_FLOOR:
            low = f"bcrypt cost {p['cost']} is below the floor of {self.BCRYPT_FLOOR}"
        elif c.scheme.startswith("argon2") and not any(
            p["m"] >= mem and p["t"] >= t and p["p"] >= 1 for mem, t in self.ARGON2_FLOORS
        ):
            low = f"{c.scheme} m={p['m']} KiB, t={p['t']} is below every OWASP-listed combination (e.g. 19456 KiB, t=2)"
        elif c.scheme == "scrypt" and not (2 ** p["ln"] * p["r"] >= 2**17 and 2 ** p["ln"] * p["r"] * p["p"] >= 2**20):
            low = f"scrypt N=2^{p['ln']}, r={p['r']}, p={p['p']} is below the floor (about N=2^17, r=8, p=1)"
        elif c.scheme in self.PBKDF2_FLOOR and p["iterations"] < self.PBKDF2_FLOOR[c.scheme]:
            low = f"{c.scheme} with {p['iterations']} iterations is below the floor of {self.PBKDF2_FLOOR[c.scheme]}"
        elif c.scheme in ("sha512crypt", "sha256crypt") and p["rounds"] < self.SHA_CRYPT_FLOOR:
            low = f"{c.scheme} with {p['rounds']} rounds is below {self.SHA_CRYPT_FLOOR}"
        elif c.scheme == "phpass" and p["log2_rounds"] < 13:
            low = f"phpass 2^{p['log2_rounds']} rounds is low"
        if low is None:
            return None
        return WeakAssessment(rule_id="GVA-HASH-003", severity=Severity.MEDIUM, reason=low + ".")
