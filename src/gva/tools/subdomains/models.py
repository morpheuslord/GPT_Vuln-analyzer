"""Inputs and shared small models for the subdomains tool."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from gva.tools.dns.models import DomainName

Origin = Literal["ct", "wordlist", "permutation", "llm"]


class SubdomainsInput(BaseModel):
    """What ``gva scan subdomains`` accepts.

    ``llm_candidates`` is how model-suggested labels enter a run. They are only ever
    treated as guesses: a label becomes a finding subject only if DNS confirms it.
    """

    model_config = ConfigDict(extra="forbid")

    domain: DomainName = Field(json_schema_extra={"primary": True})
    use_ct: bool = True
    use_wordlist: bool = True
    wordlist: Path | None = None
    permutations: bool = False
    resolve: bool = True
    probe_takeover: bool = True
    llm_candidates: list[str] = Field(default_factory=list, max_length=500)
    previous_names: list[str] = Field(default_factory=list, max_length=5000)
    max_candidates: int = Field(default=2000, ge=1, le=100_000)


class Candidate(BaseModel):
    """A name worth resolving, and where the idea came from."""

    name: str
    origin: Origin
