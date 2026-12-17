"""Collect side of the hashes tool: read files, identify, rate and optionally audit.

Everything that touches a secret happens here, inside one call, and only derived numbers
come out. A ``HashesObservation`` holds no hash, no plaintext and no username.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from gva.errors import ConfigError
from gva.tools.hashes.audit import AuditOutcome, WordlistAuditor
from gva.tools.hashes.identify import HashCandidate, HashFileReader, HashIdentifier
from gva.tools.hashes.strength import Blocklist, NistPolicy, StrengthEstimator, StrengthFeatures

if TYPE_CHECKING:
    from gva.tools.hashes.tool import HashesInput

MAX_HASH_FILE = 64 * 1024 * 1024
MAX_PASSWORD_FILE = 16 * 1024 * 1024
MAX_PASSWORDS_RATED = 20_000


class HashObservation(BaseModel):
    """One recognised hash, reduced to scheme, cost and the numbers the audit produced."""

    line_no: int
    candidate: HashCandidate
    alternatives: list[str] = []
    shared_with: int = 1  # how many entries carry exactly the same hash text
    audit: AuditOutcome | None = None


class PasswordObservation(BaseModel):
    """One rated password: its line number and derived numbers only."""

    line_no: int
    strength: StrengthFeatures
    nist_rules: list[str] = []


class HashesObservation(BaseModel):
    """Everything ``collect`` keeps. Holds no hash, salt, password or username by construction."""

    file: str | None = None
    passwords_file: str | None = None
    entries: int = 0
    locked: int = 0
    oversized: int = 0
    over_limit: int = 0
    unrecognised: list[int] = Field(default_factory=list)
    unrecognised_count: int = 0
    hashes: list[HashObservation] = []
    passwords: list[PasswordObservation] = []
    passwords_skipped: int = 0
    audit_requested: bool = False
    audit_tried: int = 0
    audit_stopped: str | None = None
    notes: list[str] = []


class HashCollector:
    """Turns the tool's input files into a ``HashesObservation``."""

    MAX_LISTED_LINES = 50

    def __init__(self) -> None:
        self._identifier = HashIdentifier()
        self._estimator = StrengthEstimator()

    def run(self, inputs: HashesInput) -> HashesObservation:
        blocklist = Blocklist.load(inputs.extra_blocklist)
        policy = NistPolicy(mfa=inputs.mfa)
        obs = HashesObservation()
        if inputs.hashes_file is not None:
            self._hashes(inputs, obs, blocklist, policy)
        if inputs.passwords_file is not None:
            self._passwords(inputs.passwords_file, obs, blocklist, policy)
        return obs

    @staticmethod
    def read_text(path: Path, limit: int) -> str:
        """Read a regular file of at most ``limit`` bytes as text; anything else is a ``ConfigError``.

        The cap applies to the bytes actually read, so special files and files that grow after
        the check cannot get past it. Error messages name the file, never its contents.
        """
        try:
            if not path.exists():
                raise ConfigError(f"{path.name}: file not found")
            if not path.is_file():
                raise ConfigError(f"{path.name}: not a regular file")
            with path.open("rb") as handle:
                data = handle.read(limit + 1)
        except OSError as exc:
            raise ConfigError(f"{path.name}: cannot be read ({type(exc).__name__})") from None
        if len(data) > limit:
            raise ConfigError(f"{path.name}: larger than {limit // (1024 * 1024)} MiB")
        return data.decode("utf-8", errors="replace")

    def _hashes(self, inputs: HashesInput, obs: HashesObservation, blocklist: Blocklist, policy: NistPolicy) -> None:
        assert inputs.hashes_file is not None
        obs.file = inputs.hashes_file.name
        read = HashFileReader().read(self.read_text(inputs.hashes_file, MAX_HASH_FILE))
        obs.locked, obs.oversized, obs.entries = read.locked, read.oversized, len(read.entries)
        obs.over_limit = read.over_limit
        shared = Counter((e.raw, e.salt) for e in read.entries)
        recognised = []
        for entry in read.entries:
            candidates = self._identifier.identify(entry)
            if not candidates:
                obs.unrecognised_count += 1
                if len(obs.unrecognised) < self.MAX_LISTED_LINES:
                    obs.unrecognised.append(entry.line_no)
                continue
            recognised.append((entry, candidates[0]))
            obs.hashes.append(
                HashObservation(
                    line_no=entry.line_no,
                    candidate=candidates[0],
                    alternatives=[c.scheme for c in candidates[1:4]],
                    shared_with=shared[(entry.raw, entry.salt)],
                )
            )
        if inputs.audit_wordlist is not None:
            obs.audit_requested = True
            auditor = WordlistAuditor(
                inputs.audit_wordlist,
                confirm_ownership=inputs.i_own_these_hashes,
                workers=inputs.workers,
                blocklist=blocklist,
                policy=policy,
                estimator=self._estimator,
            )
            report = auditor.audit(recognised)
            obs.audit_tried, obs.audit_stopped = report.candidates_tried, report.stopped
            for index, outcome in report.outcomes.items():
                obs.hashes[index].audit = outcome

    def _passwords(self, path: Path, obs: HashesObservation, blocklist: Blocklist, policy: NistPolicy) -> None:
        obs.passwords_file = path.name
        lines = self.read_text(path, MAX_PASSWORD_FILE).replace("\x00", "").splitlines()
        for line_no, password in enumerate(lines, start=1):
            if not password:
                continue
            if len(obs.passwords) >= MAX_PASSWORDS_RATED:
                obs.passwords_skipped += 1
                continue
            obs.passwords.append(
                PasswordObservation(
                    line_no=line_no,
                    strength=self._estimator.estimate(password),
                    nist_rules=[v.rule_id for v in policy.check(password, blocklist)],
                )
            )
