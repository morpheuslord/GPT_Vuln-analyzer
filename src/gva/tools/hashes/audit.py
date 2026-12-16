"""Opt-in wordlist audit for password hashes you own, run entirely on this machine.

This is the successor of the old ``passbeaker`` helper, narrowed on purpose: it only tries
the words of a wordlist you supply, never generates candidates, never calls a network and
never keeps or returns a recovered password. A hit is reduced to numbers (rank, strength,
NIST rule IDs) the moment it is found; the plaintext is dropped.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from collections.abc import Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path

from pydantic import BaseModel

from gva.errors import ConfigError
from gva.tools.hashes.identify import HashCandidate, HashEntry
from gva.tools.hashes.strength import Blocklist, NistPolicy, StrengthEstimator, StrengthFeatures

DIGESTS = frozenset({"md5", "sha1", "sha224", "sha256", "sha384", "sha512"})
PBKDF2_DIGESTS = {"pbkdf2-sha1": "sha1", "pbkdf2-sha256": "sha256", "pbkdf2-sha512": "sha512"}
MAX_PBKDF2_ITERATIONS = 5_000_000
CHUNK_WORDS = 5000
DEADLINE_CHECK_EVERY = 8


@dataclass
class _Hit:
    rank: int
    word: bytes


class _Matcher:
    """Something that can tell which targets a candidate word opens."""

    def hits(self, word: bytes) -> list[int]:
        raise NotImplementedError

    def targets(self) -> list[int]:
        """Positions of the hashes this matcher is trying to open."""
        raise NotImplementedError


class _DigestSet(_Matcher):
    """Many unsalted hashes of one algorithm: one digest per word, then a dictionary lookup."""

    def __init__(self, algo: str, table: dict[str, list[int]]) -> None:
        self.algo, self.table = algo, table

    def hits(self, word: bytes) -> list[int]:
        if self.algo == "ntlm":
            data = hashlib.new("md4", word.decode("utf-8", "replace").encode("utf-16le")).hexdigest()
        else:
            data = getattr(hashlib, self.algo)(word, usedforsecurity=False).hexdigest()
        return self.table.get(data, [])

    def targets(self) -> list[int]:
        return [i for ids in self.table.values() for i in ids]


class _Salted(_Matcher):
    """A ``hash:salt`` pair; both salt-first and salt-last layouts are tried."""

    def __init__(self, index: int, algo: str, digest: str, salt: bytes) -> None:
        self.index, self.algo, self.digest, self.salt = index, algo, digest, salt

    def hits(self, word: bytes) -> list[int]:
        make = getattr(hashlib, self.algo)
        for data in (self.salt + word, word + self.salt):
            if make(data, usedforsecurity=False).hexdigest() == self.digest:
                return [self.index]
        return []

    def targets(self) -> list[int]:
        return [self.index]


class _Pbkdf2(_Matcher):
    def __init__(self, index: int, digest: str, iterations: int, salt: bytes, expected: bytes) -> None:
        self.index, self.digest, self.iterations, self.salt, self.expected = index, digest, iterations, salt, expected

    def hits(self, word: bytes) -> list[int]:
        derived = hashlib.pbkdf2_hmac(self.digest, word, self.salt, self.iterations, dklen=len(self.expected))
        return [self.index] if derived == self.expected else []

    def targets(self) -> list[int]:
        return [self.index]


class _Bcrypt(_Matcher):
    def __init__(self, index: int, encoded: bytes) -> None:
        self.index, self.encoded = index, encoded

    def hits(self, word: bytes) -> list[int]:
        import bcrypt  # type: ignore[import-not-found]

        try:
            return [self.index] if bcrypt.checkpw(word[:72], self.encoded) else []
        except ValueError:
            return []

    def targets(self) -> list[int]:
        return [self.index]


def _scan_chunk(
    words: list[bytes], start_rank: int, matchers: list[_Matcher], deadline: float
) -> tuple[dict[int, _Hit], bool]:
    """Try every word against every matcher. Returns hits by target index and whether time ran out."""
    found: dict[int, _Hit] = {}
    for offset, word in enumerate(words):
        if offset % DEADLINE_CHECK_EVERY == 0 and time.monotonic() > deadline:
            return found, True
        for matcher in matchers:
            for index in matcher.hits(word):
                found.setdefault(index, _Hit(start_rank + offset, word))
    return found, False


class AuditOutcome(BaseModel):
    """What the audit learned about one hash. Never contains the password."""

    cracked: bool = False
    guess_rank: int | None = None
    skipped_reason: str | None = None
    strength: StrengthFeatures | None = None
    nist_rules: list[str] = []


class AuditReport(BaseModel):
    outcomes: dict[int, AuditOutcome] = {}
    candidates_tried: int = 0
    stopped: str | None = None


class WordlistAuditor:
    """Checks hashes against a local wordlist. Refuses to run unless ownership is confirmed."""

    def __init__(
        self,
        wordlist: Path,
        *,
        confirm_ownership: bool,
        workers: int = 1,
        max_candidates: int = 5_000_000,
        max_seconds: float = 300.0,
        estimator: StrengthEstimator | None = None,
        blocklist: Blocklist | None = None,
        policy: NistPolicy | None = None,
    ) -> None:
        if confirm_ownership is not True:
            raise ConfigError("the wordlist audit only runs on hashes you own; confirm ownership to enable it")
        if not wordlist.is_file():
            raise ConfigError(f"wordlist not found: {wordlist.name}")
        self.wordlist = wordlist
        self.workers = max(1, workers)
        self.max_candidates = max_candidates
        self.max_seconds = max_seconds
        self.estimator = estimator or StrengthEstimator()
        self.blocklist = blocklist or Blocklist.load()
        self.policy = policy or NistPolicy()

    def audit(self, items: Sequence[tuple[HashEntry, HashCandidate]]) -> AuditReport:
        """Audit ``(entry, best candidate)`` pairs. Results are keyed by position in ``items``."""
        report = AuditReport()
        matchers = self._build_matchers(items, report)
        if not matchers:
            return report
        deadline = time.monotonic() + self.max_seconds
        hits: dict[int, _Hit] = {}
        tried = 0
        timed_out = False
        pool = ProcessPoolExecutor(max_workers=self.workers) if self.workers > 1 else None
        try:
            for wave in self._waves():
                if not matchers or timed_out:
                    break
                jobs = [(words, rank, matchers, deadline) for rank, words in wave]
                if pool:
                    results = list(pool.map(_scan_chunk, *zip(*jobs, strict=True)))
                else:
                    results = [_scan_chunk(*job) for job in jobs]
                for (found, expired), (_, words) in zip(results, wave, strict=True):
                    tried += len(words)
                    timed_out = timed_out or expired
                    for index, hit in found.items():
                        if index not in hits or hit.rank < hits[index].rank:
                            hits[index] = hit
                matchers = [m for m in matchers if not all(i in hits for i in m.targets())]
        finally:
            if pool:
                pool.shutdown(wait=True, cancel_futures=True)
        report.candidates_tried = tried
        if timed_out:
            report.stopped = "time limit reached"
        elif tried >= self.max_candidates:
            report.stopped = "candidate limit reached"
        for index, hit in hits.items():
            report.outcomes[index] = self._outcome(hit)
        for index in range(len(items)):
            report.outcomes.setdefault(index, AuditOutcome())
        return report

    def _outcome(self, hit: _Hit) -> AuditOutcome:
        text = hit.word.decode("utf-8", "replace")
        features = self.estimator.estimate(text)
        nist = [v.rule_id for v in self.policy.check(text, self.blocklist)]
        return AuditOutcome(cracked=True, guess_rank=hit.rank + 1, strength=features, nist_rules=nist)

    def _waves(self) -> Iterator[list[tuple[int, list[bytes]]]]:
        """Stream the wordlist as waves of ``(first rank, words)`` chunks, one chunk per worker."""
        wave: list[tuple[int, list[bytes]]] = []
        words: list[bytes] = []
        rank = total = 0
        with self.wordlist.open("rb") as handle:
            for line in handle:
                word = line.rstrip(b"\r\n")
                if not word:
                    continue
                if total >= self.max_candidates:
                    break
                total += 1
                words.append(word)
                if len(words) == CHUNK_WORDS:
                    wave.append((rank, words))
                    rank, words = total, []
                    if len(wave) >= self.workers:
                        yield wave
                        wave = []
        if words:
            wave.append((rank, words))
        if wave:
            yield wave

    def _build_matchers(
        self, items: Sequence[tuple[HashEntry, HashCandidate]], report: AuditReport
    ) -> list[_Matcher]:
        matchers: list[_Matcher] = []
        sets: dict[str, dict[str, list[int]]] = {}
        for index, (entry, cand) in enumerate(items):
            reason = None
            if cand.scheme in DIGESTS or cand.scheme == "ntlm":
                reason = self._digest(index, entry, cand, sets, matchers)
            elif cand.scheme in PBKDF2_DIGESTS:
                reason = self._pbkdf2(index, entry, cand, matchers)
            elif cand.scheme == "bcrypt":
                if find_spec("bcrypt") is None:
                    reason = "the bcrypt module is not installed"
                else:
                    matchers.append(_Bcrypt(index, entry.raw.encode()))
            else:
                reason = f"{cand.scheme} is not supported by the local audit"
            if reason:
                report.outcomes[index] = AuditOutcome(skipped_reason=reason)
        matchers.extend(_DigestSet(algo, table) for algo, table in sets.items())
        return matchers

    @staticmethod
    def _digest(
        index: int, entry: HashEntry, cand: HashCandidate, sets: dict[str, dict[str, list[int]]], out: list[_Matcher]
    ) -> str | None:
        if cand.scheme == "ntlm":
            try:
                hashlib.new("md4", b"")
            except ValueError:
                return "this Python's OpenSSL has no MD4, which NTLM needs"
        digest = entry.raw.lower()
        if entry.salt is not None and cand.scheme != "ntlm":
            out.append(_Salted(index, cand.scheme, digest, entry.salt.encode()))
        else:
            sets.setdefault(cand.scheme, {}).setdefault(digest, []).append(index)
        return None

    @staticmethod
    def _pbkdf2(index: int, entry: HashEntry, cand: HashCandidate, out: list[_Matcher]) -> str | None:
        iterations = cand.params.get("iterations", 0)
        if not 1 <= iterations <= MAX_PBKDF2_ITERATIONS:
            return "the PBKDF2 iteration count is outside what the audit will run"
        try:
            if entry.raw.startswith("$"):  # passlib: adapted base64 with "." for "+" and no padding
                _, _, _, salt_text, hash_text = entry.raw.split("$")
                salt, expected = (_ab64(salt_text), _ab64(hash_text))
            else:  # Django: the salt is plain text, the hash is standard base64
                _, _, salt_text, hash_text = entry.raw.split("$")
                salt, expected = salt_text.encode(), base64.b64decode(hash_text, validate=True)
        except (ValueError, base64.binascii.Error):
            return "the PBKDF2 hash could not be decoded"
        out.append(_Pbkdf2(index, PBKDF2_DIGESTS[cand.scheme], iterations, salt, expected))
        return None


def _ab64(text: str) -> bytes:
    """Decode passlib's adapted base64."""
    if not re.fullmatch(r"[A-Za-z0-9./+=]*", text):
        raise ValueError("bad base64")
    text = text.replace(".", "+")
    return base64.b64decode(text + "=" * (-len(text) % 4))
