"""The ``config`` tool: audit firewall rules and sshd_config files you hand it."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
from gva.core.findings import Claim, VerificationStatus
from gva.core.progress_thread import ThreadProgress
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.errors import ConfigError
from gva.scope import SafetyTier
from gva.tools.config_audit.batfish import BatfishAdapter, BatfishResult
from gva.tools.config_audit.checks import ConfigReportBuilder, ParsedFile
from gva.tools.config_audit.evidence import ConfigEvidenceBuilder
from gva.tools.config_audit.parsers import detect_format

if TYPE_CHECKING:
    from pydantic_ai import Tool as AgentTool

    from gva.core.run import RunContext
    from gva.llm.quarantine import Quarantine

MAX_FILE_BYTES = 16 * 1024 * 1024
KINDS = ("iptables", "nftables", "sshd", "batfish")
KIND_WORDS = {"shadow": "shadowing", "redundan": "redundancy", "correlat": "correlation", "generali": "generalisation"}


class ConfigAuditInput(BaseModel):
    """Files to audit. ``paths`` also takes one string, split on the OS path separator (``:`` on Linux)."""

    model_config = ConfigDict(extra="forbid")

    paths: list[Path] = Field(min_length=1, max_length=50, json_schema_extra={"primary": True})
    kind: Literal["auto", "iptables", "nftables", "sshd", "batfish"] = "auto"
    batfish_host: str | None = Field(default=None, max_length=253)
    max_rules_per_chain: int = Field(default=2000, ge=1, le=20000)

    @field_validator("paths", mode="before")
    @classmethod
    def _split_single_string(cls, value: Any) -> Any:
        # The CLI hands every --input value over as one string.
        if isinstance(value, str | Path):
            return [p for p in str(value).split(os.pathsep) if p]
        return value


class ConfigAuditTool(Tool[ConfigAuditInput]):
    """Local, read-only audit. No target is contacted; the only network use is an optional Batfish service."""

    spec = ToolSpec(
        name="config",
        summary="Audit iptables, nftables and sshd configs for firewall anomalies and CIS-style hardening gaps.",
        tier=SafetyTier.PASSIVE,
        input_model=ConfigAuditInput,
    )

    def __init__(self) -> None:
        self._builder = ConfigReportBuilder()
        self._evidence = ConfigEvidenceBuilder()
        self._cache: tuple[RawObservation, list[ParsedFile]] | None = None

    async def collect(self, inputs: ConfigAuditInput, ctx: RunContext) -> RawObservation:
        progress = ctx.progress
        await progress.stage(f"config: reading {len(inputs.paths)} files", files=len(inputs.paths))
        files: list[dict[str, str]] = []
        async with progress.task("files", len(inputs.paths), "files") as task:
            for path in inputs.paths:
                files.append(await asyncio.to_thread(self._read, path, inputs.kind))
                await task.advance(item=path.name)
        bf_result: dict[str, Any] | None = None
        bf_files = {f["name"]: f["text"] for f in files if f["kind"] == "batfish"}
        if bf_files:
            adapter = BatfishAdapter(host=inputs.batfish_host)
            await progress.stage(
                f"config: running Batfish on {len(bf_files)} files at {adapter.host}",
                files=len(bf_files),
                host=adapter.host,
            )
            result: BatfishResult = await asyncio.to_thread(adapter.analyse, bf_files)
            for warning in result.warnings:
                await progress.warning(f"config: {warning}")
            await progress.stage(f"config: Batfish found {len(result.anomalies)} anomalies")
            bf_result = result.model_dump()
        raw = RawObservation(
            tool="config",
            subject=", ".join(f["name"] for f in files)[:200],
            data={"files": files, "batfish": bf_result, "max_rules_per_chain": inputs.max_rules_per_chain},
            collected_at=datetime.now(UTC),
        )
        await self._check(raw, ctx)
        return raw

    async def _check(self, raw: RawObservation, ctx: RunContext) -> None:
        """Parse and analyse now, with progress, and keep the result for ``analyse`` on this same observation.

        The observation is not changed. If parsing fails here it is left to ``analyse``, which raises as before.
        """
        await ctx.progress.stage(f"config: parsing and checking {len(raw.data['files'])} files")
        progress = ThreadProgress(ctx.progress)
        try:
            parsed = await progress.run(lambda: self._builder.parse(raw, progress=progress))
        # Crash barrier around the parsers: analyse() parses again and reports the failure the usual way.
        except (KeyError, ValueError, TypeError, AttributeError, IndexError, RecursionError) as exc:
            await ctx.progress.warning(f"config: checks could not run during collection ({type(exc).__name__})")
            return
        self._cache = (raw, parsed)

    @staticmethod
    def _read(path: Path, kind: str) -> dict[str, str]:
        """Read one regular file of at most ``MAX_FILE_BYTES``; anything else is a ``ConfigError``.

        The size is enforced on the bytes actually read, so a file that grows after the check
        or a /proc file that reports size 0 cannot slip past the cap.
        """
        try:
            if not path.exists():
                raise ConfigError(f"{path.name}: file not found")
            if not path.is_file():
                raise ConfigError(f"{path.name}: not a regular file")
            with path.open("rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise ConfigError(f"{path.name}: cannot be read ({type(exc).__name__})") from None
        if len(data) > MAX_FILE_BYTES:
            raise ConfigError(f"{path.name}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
        text = data.decode("utf-8", errors="replace")
        detected = detect_format(text) if kind == "auto" else kind
        if detected not in KINDS:
            raise ConfigError(f"{path.name}: cannot tell what kind of config this is; pass kind explicitly")
        return {"name": path.name, "kind": detected, "text": text}

    def _parsed(self, raw: RawObservation) -> list[ParsedFile]:
        """Parse once per observation; ``analyse``, ``evidence_pack`` and ``recheck`` share the result."""
        if self._cache is None or self._cache[0] is not raw:
            self._cache = (raw, self._builder.parse(raw))
        return self._cache[1]

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        return self._builder.report(raw, self._parsed(raw))

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        spans = self._evidence.untrusted_spans(report, self._parsed(raw))
        return quarantine.build(report, spans, self.instructions())

    def llm_tools(self, report: DeterministicReport, raw: RawObservation) -> list[AgentTool[Any]]:
        return []

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Check a claim that two or more cited rules form a named anomaly by asking the analyser again."""
        text = f"{claim.title} {claim.reasoning}".lower()
        kinds = {kind for word, kind in KIND_WORDS.items() if word in text}
        cited = []
        for ref in claim.evidence_refs:
            try:
                fact = report.fact(ref)
            except KeyError:
                return None
            if fact.kind == "fw.rule" and isinstance(fact.value, dict):
                cited.append((int(ref.split(":")[1]), str(fact.value["rule_id"])))
        if len(kinds) != 1 or len(cited) < 2 or len({idx for idx, _ in cited}) != 1:
            return None
        parsed = self._parsed(raw)[cited[0][0]]
        wanted = {rule_id for _, rule_id in cited}
        kind = next(iter(kinds))
        found = any(a.kind == kind and wanted <= set(a.rule_ids) for a in parsed.anomalies)
        return VerificationStatus.VERIFIED if found else VerificationStatus.REFUTED

    def instructions(self) -> str:
        return (
            "You are given facts about specific firewall rules or sshd settings that a deterministic analyser "
            "already flagged. Explain what each finding means, what intent the rules may have had and what "
            "could go wrong. Never claim an anomaly the facts do not list, never invent rules or addresses, "
            "and never suggest applying a change automatically; any fix needs human review."
        )
