"""The one contract every GVA capability implements, and the registry that finds them.

A tool only does the deterministic work: ``collect`` touches the target or data source,
``analyse`` turns what it saw into facts and findings, and ``evidence_pack`` decides what
an LLM may see. Quarantine, the blind pass, reconciliation, verification, aggregation and
output all belong to ``HybridPipeline``; a tool never calls a model itself.

Owned by Foundation Task 5.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import shutil
from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path, PurePath
from typing import TYPE_CHECKING, Any, ClassVar, Final, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from gva.errors import RECOVERABLE_ERRORS, ConfigError, ToolUnavailable
from gva.scope import SafetyTier

if TYPE_CHECKING:
    from pydantic_ai import Tool as AgentTool

    from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack
    from gva.core.findings import Claim, VerificationStatus
    from gva.core.run import RunContext
    from gva.llm.quarantine import Quarantine

InputT = TypeVar("InputT", bound=BaseModel)

# What Tool.recheck answers when the tool has no deterministic way to check a claim.
CANNOT_RECHECK: Final = None


class ToolSpec(BaseModel):
    """What a tool is, how risky it is and what it needs installed.

    ``input_model`` is the Pydantic model ``collect`` receives. Mark its main field with
    ``json_schema_extra={"primary": True}`` so ``gva scan TOOL --target T`` knows where
    ``T`` goes. ``extra`` names the pip extra that provides ``required_modules``.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    summary: str
    tier: SafetyTier
    input_model: type[BaseModel]
    extra: str | None = None
    required_modules: tuple[str, ...] = ()
    required_binaries: tuple[str, ...] = ()
    llm_enabled: bool = True
    consumes_findings: bool = False


class RawObservation(BaseModel):
    """Exactly what ``collect`` saw, before any analysis.

    ``data`` is tool-specific. ``untrusted_strings`` maps a span ID to raw,
    attacker-controlled text (banners, TXT records, HTTP bodies, log lines); quarantine
    normalises and pseudonymises every one of them before a model sees it.
    """

    tool: str
    subject: str
    data: Any = None
    untrusted_strings: dict[str, str] = Field(default_factory=dict)
    collected_at: datetime


class Tool(ABC, Generic[InputT]):
    """Base class for every tool. Subclasses set ``spec`` and implement ``collect`` and ``analyse``."""

    spec: ClassVar[ToolSpec]

    @abstractmethod
    async def collect(self, inputs: InputT, ctx: RunContext) -> RawObservation:
        """Gather raw data. The only method that may contact a target or data source.

        Resolve names with ``ctx.resolve`` (it applies the scope after DNS) and check
        ports with ``ctx.guard.check_port`` before connecting.
        """

    @abstractmethod
    def analyse(self, raw: RawObservation) -> DeterministicReport:
        """Turn a raw observation into facts and deterministic findings. Pure: no I/O, no clock."""

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        """Build what the LLM may see, plus any suspicious-content findings quarantine raised.

        The default is ``quarantine.build(report, raw.untrusted_strings, self.instructions())``.
        Override it to drop fields a model must never see (secrets, raw tokens, hashes),
        but always route the result through ``quarantine``.
        """
        return quarantine.build(report, raw.untrusted_strings, self.instructions())

    def llm_tools(self, report: DeterministicReport, raw: RawObservation) -> list[AgentTool[Any]]:
        """Read-only lookups the agent may call (for example ``get_stream(id)``). Default: none."""
        del report, raw  # the default offers nothing; tools that do offer lookups read both
        return []

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Check an LLM-added claim deterministically. ``None`` means this tool cannot check it."""
        del claim, report, raw  # the default cannot check anything; tools that can use all three
        return CANNOT_RECHECK

    def parse_inputs(self, inputs: dict[str, Any] | BaseModel) -> InputT:
        """Validate raw inputs against ``spec.input_model``; a bad dict raises ``ConfigError``."""
        model = self.spec.input_model
        if isinstance(inputs, model):
            return inputs  # type: ignore[return-value]
        if isinstance(inputs, BaseModel):
            raise ConfigError(f"Tool {self.spec.name!r} expects {model.__name__} inputs, got {type(inputs).__name__}.")
        try:
            return model.model_validate(inputs)  # type: ignore[return-value]
        except ValidationError as err:
            # Report where each problem is, never the offending values (they may be secrets).
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc']) or 'input'}: {e['msg']}"
                for e in err.errors(include_input=False, include_url=False)
            )
            raise ConfigError(f"Invalid inputs for tool {self.spec.name!r}: {problems}") from None

    def instructions(self) -> str:
        """Task instructions for the model. Default: built from ``spec.summary``."""
        return f"{self.spec.summary}\nAnalyse the evidence and report only what it supports."

    @staticmethod
    def _module_present(module: str) -> bool:
        """True when the module can be found; a missing parent package counts as missing."""
        try:
            return importlib.util.find_spec(module) is not None
        except (ImportError, ValueError):
            return False

    def check_available(self) -> None:
        """Raise ``ToolUnavailable`` naming the missing module (with its pip extra) or binary.

        The install hint reads ``pip install 'gva-analyzer[<extra>]'``.
        """
        hint = f"pip install 'gva-analyzer[{self.spec.extra}]'" if self.spec.extra else None
        for module in self.spec.required_modules:
            if not self._module_present(module):
                suffix = f" Install it with: {hint}" if hint else ""
                raise ToolUnavailable(f"Tool {self.spec.name!r} needs the Python module {module!r}.{suffix}", hint)
        for binary in self.spec.required_binaries:
            if shutil.which(binary) is None:
                raise ToolUnavailable(f"Tool {self.spec.name!r} needs the program {binary!r} on PATH.")


class FileRoot:
    """The folder that every local file named in a tool's inputs must stay inside.

    The CLI and the TUI trust the person at the keyboard and use no root. A server (the REST
    API, the web UI and the workflows it runs) uses one, so a remote caller cannot make GVA
    read, write or run any file the server can reach: a scope, a pcap, a hash file, a
    testssl.sh path. Every ``Path`` in the inputs, nested models and lists included, must
    resolve inside the root after symlinks are followed. A ``str`` field marked
    ``json_schema_extra={"local_path": True}`` counts too when it is a bare path or a
    ``file://`` URL; other URLs (``s3://`` and so on) are not files on this machine.

    Relative paths are resolved the way a tool opens them, from the process's working folder.
    """

    MAX_DEPTH = 8

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def check(self, tool: str, model: BaseModel) -> None:
        """Raise ``ConfigError`` naming the field (never its value) if any file is outside the root."""
        for label, path in self._paths(model, "", 0):
            try:
                inside = path.resolve().is_relative_to(self.root)
            except (OSError, ValueError, RuntimeError):  # null bytes, names too long, symlink loops
                inside = False
            if not inside:
                raise ConfigError(f"input {label!r} of tool {tool!r} must name a file inside the server's folder")

    @classmethod
    def _paths(cls, value: object, label: str, depth: int) -> Iterator[tuple[str, Path]]:
        if depth > cls.MAX_DEPTH:
            # Real tool inputs are never this deep; refuse rather than leave part of them unchecked.
            raise ConfigError(f"input {label!r} is nested too deeply to check its files")
        if isinstance(value, PurePath):
            yield label, Path(value)
        elif isinstance(value, BaseModel):
            for name, info in type(value).model_fields.items():
                field = f"{label}.{name}" if label else name
                item = getattr(value, name)
                extra = info.json_schema_extra
                if isinstance(item, str) and isinstance(extra, dict) and extra.get("local_path"):
                    local = cls._local(item)
                    if local is not None:
                        yield field, local
                else:
                    yield from cls._paths(item, field, depth + 1)
        elif isinstance(value, list | tuple | set | frozenset):
            for item in value:
                yield from cls._paths(item, label, depth + 1)
        elif isinstance(value, dict):
            for item in value.values():
                yield from cls._paths(item, label, depth + 1)

    @staticmethod
    def _local(text: str) -> Path | None:
        """The local file a path-or-URL string names, or None when it names a remote location."""
        if text.lower().startswith("file://"):
            return Path(text[len("file://") :])
        scheme, sep, _ = text.partition("://")
        if sep and scheme.isascii() and scheme.isalnum():
            return None
        return Path(text)


class ToolRegistry:
    """Finds tools through the ``gva.tools`` entry-point group and hands out instances.

    A broken entry point (import error, not a ``Tool`` subclass) is remembered with its
    reason instead of crashing, so ``gva tools`` can show it and ``get`` can explain it.
    """

    def __init__(self) -> None:
        # Name -> tool class for tools that loaded, name -> reason for those that did not.
        self._tools: dict[str, type[Tool[Any]]] = {}
        self._broken: dict[str, str] = {}
        # Entry-point name -> the class it registered, so loading the group twice is harmless
        # while a second entry point for an already registered tool is still reported.
        self._entries: dict[str, type[Tool[Any]]] = {}

    def load_entry_points(self, group: str = "gva.tools") -> None:
        """Import every entry point in ``group``; record a reason for any that fails."""
        for entry in importlib.metadata.entry_points(group=group):
            try:
                cls = entry.load()
                if self._entries.get(entry.name) is cls:
                    continue  # this same entry point was registered by an earlier call
                self.register(cls)
                self._entries[entry.name] = cls
            except RECOVERABLE_ERRORS as err:  # a broken plugin must never take the whole CLI down
                # NotImplementedError is how unfinished tools announce themselves.
                self._broken[entry.name] = f"{type(err).__name__}: {err}"

    def register(self, cls: type[Tool[Any]]) -> type[Tool[Any]]:
        """Add a tool class (usable as a decorator). A second tool with the same name raises ``ConfigError``."""
        if not (isinstance(cls, type) and issubclass(cls, Tool)):
            raise ConfigError(f"{cls!r} is not a Tool subclass.")
        spec = getattr(cls, "spec", None)
        if not isinstance(spec, ToolSpec):
            raise ConfigError(f"{cls.__name__} does not define a ToolSpec.")
        if spec.name in self._tools:
            raise ConfigError(f"Tool name {spec.name!r} is already registered.")
        self._tools[spec.name] = cls
        self._broken.pop(spec.name, None)
        return cls

    def get(self, name: str) -> Tool[Any]:
        """Return a new instance of the named tool.

        Unknown names, broken entry points and unimplemented tools raise ``ToolUnavailable``
        carrying the stored reason.
        """
        if name in self._tools:
            return self._tools[name]()
        if name in self._broken:
            raise ToolUnavailable(f"Tool {name!r} could not be loaded: {self._broken[name]}")
        raise ToolUnavailable(f"Unknown tool {name!r}. Known tools: {', '.join(self.names()) or 'none'}.")

    def names(self) -> list[str]:
        """Every known tool name, loaded or broken, sorted."""
        return sorted({*self._tools, *self._broken})

    def status(self) -> dict[str, str]:
        """Tool name -> ``"ok"`` or the reason it cannot run (broken import, missing extra or binary)."""
        report = dict(self._broken)
        for name, cls in self._tools.items():
            try:
                cls().check_available()
                report[name] = "ok"
            except ToolUnavailable as err:
                report[name] = str(err)
            except RECOVERABLE_ERRORS as err:  # a tool whose constructor blows up must not break the listing
                report[name] = f"{type(err).__name__}: {err}"
        return dict(sorted(report.items()))


registry = ToolRegistry()
