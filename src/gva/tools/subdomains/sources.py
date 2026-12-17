"""Where candidate subdomain names come from: CT logs, a wordlist, permutations, LLM labels.

Every source returns names only. Nothing here proves a name exists; the resolver does.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from importlib import resources
from pathlib import Path

import httpx
from pydantic import BaseModel

from gva.errors import ConfigError
from gva.tools.subdomains.models import Candidate, Origin

_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


class SourceResult(BaseModel):
    """Candidates plus anything the caller should know about how they were gathered."""

    candidates: list[Candidate] = []
    warnings: list[str] = []
    wildcards: list[str] = []


class CandidateSource(ABC):
    """Produces candidate names for one domain."""

    origin: Origin

    @staticmethod
    def valid_name(name: str, domain: str) -> bool:
        """True for a syntactically valid name strictly below ``domain``."""
        if not name.endswith("." + domain) or len(name) > 253:
            return False
        return all(_LABEL.fullmatch(label) for label in name.split("."))

    @abstractmethod
    async def names(self, domain: str) -> SourceResult:
        """Return candidates below ``domain``. Must not raise for network or data problems."""


class CrtShSource(CandidateSource):
    """Certificate Transparency names from crt.sh (passive: nothing is sent to the target).

    The answer is hostile input: the body is size-capped, JSON errors (including absurd
    nesting) become warnings, and only syntactically valid A-label names strictly below
    the domain survive. Unicode (U-label) names, emails, wildcards, spaces and names that
    merely contain the domain are dropped.
    """

    origin: Origin = "ct"
    URL = "https://crt.sh/"
    MAX_BYTES = 20 * 1024 * 1024
    MAX_NAMES = 10_000

    def __init__(self, http: httpx.AsyncClient | None = None, timeout: float = 30.0) -> None:
        self.http = http
        self.timeout = timeout

    async def names(self, domain: str) -> SourceResult:
        result = SourceResult()
        client = self.http or httpx.AsyncClient(timeout=self.timeout, follow_redirects=False)
        try:
            params = {"q": f"%.{domain}", "output": "json"}
            async with client.stream("GET", self.URL, params=params, follow_redirects=False) as response:
                if response.status_code != 200:
                    result.warnings.append(f"crt.sh answered HTTP {response.status_code}")
                    return result
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > self.MAX_BYTES:
                        result.warnings.append("crt.sh answer larger than the size cap, ignored")
                        return result
        except httpx.HTTPError as exc:
            result.warnings.append(f"crt.sh unreachable ({type(exc).__name__})")
            return result
        finally:
            if self.http is None:
                await client.aclose()
        try:
            rows = json.loads(bytes(body))
        except (ValueError, RecursionError):
            result.warnings.append("crt.sh did not return JSON")
            return result
        if not isinstance(rows, list):
            result.warnings.append("crt.sh returned an unexpected shape")
            return result
        seen: set[str] = set()
        wildcards: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            for field in ("name_value", "common_name"):
                value = row.get(field)
                for raw in value.split("\n") if isinstance(value, str) else []:
                    name = raw.strip().lower().rstrip(".")
                    if name.startswith("*."):
                        name = name[2:]
                        if name == domain or self.valid_name(name, domain):
                            wildcards.add(name)
                    if name != domain and self.valid_name(name, domain):
                        seen.add(name)
        if len(seen) > self.MAX_NAMES:
            result.warnings.append(f"crt.sh listed {len(seen)} names; kept the first {self.MAX_NAMES}")
        result.candidates = [Candidate(name=n, origin="ct") for n in sorted(seen)[: self.MAX_NAMES]]
        result.wildcards = sorted(wildcards)[: self.MAX_NAMES]
        return result


class WordlistSource(CandidateSource):
    """Labels from the bundled wordlist or a user file."""

    origin: Origin = "wordlist"
    MAX_BYTES = 10 * 1024 * 1024

    def __init__(self, path: Path | None = None, limit: int = 2000) -> None:
        self.path = path
        self.limit = limit

    def _read(self) -> str:
        if self.path is None:
            return resources.files("gva.data").joinpath("wordlists/subdomains.txt").read_text("utf-8")
        try:
            with self.path.open("rb") as handle:
                return handle.read(self.MAX_BYTES).decode("utf-8", "ignore")
        except OSError as exc:
            raise ConfigError(f"cannot read wordlist {self.path}: {exc.strerror or exc}") from exc

    async def names(self, domain: str) -> SourceResult:
        words: list[str] = []
        seen: set[str] = set()
        for line in self._read().splitlines():
            word = line.strip().lower()
            if not word or word.startswith("#") or word in seen:
                continue
            seen.add(word)
            if all(_LABEL.fullmatch(label) for label in word.split(".")):
                words.append(word)
            if len(words) >= self.limit:
                break
        return SourceResult(candidates=[Candidate(name=f"{w}.{domain}", origin="wordlist") for w in words])


class PermutationSource(CandidateSource):
    """AlterX-style variations of names already known: env words and number steps."""

    origin: Origin = "permutation"
    WORDS = ("dev", "test", "stg", "staging", "prod", "uat", "qa", "old", "new", "int")
    MAX_SEEDS = 100

    def __init__(self, seeds: list[str], limit: int = 2000) -> None:
        self.seeds = seeds[: self.MAX_SEEDS]
        self.limit = limit

    async def names(self, domain: str) -> SourceResult:
        out: dict[str, None] = {}
        for seed in self.seeds:
            first, _, rest = seed.partition(".")
            variants = [f"{first}-{w}" for w in self.WORDS] + [f"{w}-{first}" for w in self.WORDS]
            match = re.match(r"^(.*?)(\d+)$", first)
            if match:
                number = int(match.group(2))
                variants += [f"{match.group(1)}{n}" for n in (number - 1, number + 1) if n >= 0]
            for variant in variants:
                name = f"{variant}.{rest}"
                if name != seed and self.valid_name(name, domain):
                    out[name] = None
                if len(out) >= self.limit:
                    break
        return SourceResult(candidates=[Candidate(name=n, origin="permutation") for n in list(out)[: self.limit]])


class LlmLabelSource(CandidateSource):
    """Model-suggested labels, cleaned and capped. They stay guesses until DNS answers."""

    origin: Origin = "llm"
    CAP = 50

    def __init__(self, labels: list[str], known: set[str]) -> None:
        self.labels = labels
        self.known = known

    async def names(self, domain: str) -> SourceResult:
        result = SourceResult()
        kept: dict[str, None] = {}
        for label in self.labels:
            clean = label.strip().lower() if isinstance(label, str) else ""
            if not _LABEL.fullmatch(clean) or f"{clean}.{domain}" in self.known:
                continue
            kept[clean] = None
        if len(kept) > self.CAP:
            result.warnings.append(f"LLM label list cut from {len(kept)} to {self.CAP}")
        result.candidates = [Candidate(name=f"{label}.{domain}", origin="llm") for label in list(kept)[: self.CAP]]
        return result
