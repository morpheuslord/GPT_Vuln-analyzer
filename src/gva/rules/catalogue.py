"""The rule catalogue: every rule that may run, where it came from, and why a rule is not running.

Rules come from three places, in rising precedence: the pack bundled with GVA, the installed upstream
sources that are switched on, and the user's own folders. A rule in a higher place beats one with the
same id, and a rule may name another in ``replaces`` to stand in for it. Settings then switch rules off
or change their level, bands and window, and each remaining rule is compiled to SQL. Everything that
happens on the way is written to the rules log.
"""

from __future__ import annotations

import importlib.resources
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel, Field

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.triage import CORE_RULES, check_settings
from gva.rules.compiler import CompiledRule, RuleCompiler
from gva.rules.engine import RuleSourceStats
from gva.rules.fields import FieldCatalog
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import (
    GVA_SOURCE,
    LOCAL_SOURCE,
    LoadResult,
    LogSource,
    Provenance,
    RuleFormat,
    RuleOverride,
    RuleSkipped,
    RuleSpec,
    SkipReason,
)
from gva.rules.sources import SourceManager

if TYPE_CHECKING:
    from gva.rules.audit import RulesLog
    from gva.settings import Settings

__all__ = ["CatalogueEntry", "RuleCatalogue", "RuleSourceStats"]

Origin = Literal["bundled", "source", "local"]
RANK: dict[str, int] = {"bundled": 0, "source": 1, "local": 2}


class CatalogueEntry(BaseModel):
    """One rule in the catalogue. ``compiled`` is None when it is switched off or cannot run (see ``reason``)."""

    spec: RuleSpec
    compiled: CompiledRule | None = None
    origin: Origin
    file: str
    # Ids of rules this one took the place of (same id in a lower place, or named in ``replaces``).
    replaced: list[str] = Field(default_factory=list)
    enabled: bool = True
    reason: str = ""
    # True while the rule is chosen to run but not compiled yet (a lazy catalogue compiles it when data needs it).
    pending: bool = False


class OverrideReader:
    """Turns a settings entry for one rule into a ``RuleOverride``.

    Understands the new names (``level``, ``bands``, ``timespan_s``, ``group_by``) and the options of the
    old triage rules (``severity``, ``window_s``, ``medium``, ``high``, ``medium_bytes``, ``high_bytes``,
    ``min_users``), so ``[settings.triage]`` and ``--rule-option GVA-ING-021.medium=30`` keep working.
    """

    BAND_OPTIONS: ClassVar[dict[str, str]] = {
        "medium": "medium", "high": "high", "medium_bytes": "medium", "high_bytes": "high", "min_users": "high",
    }  # fmt: skip
    # Old options a rule file cannot take; they are ignored with a note (copy the rule to change it).
    DROPPED: ClassVar[frozenset[str]] = frozenset(
        {"ports", "allowed_only_formats", "min_sources", "codes", "extra_patterns", "disabled_patterns", "agents",
         "min_label", "min_entropy", "entropy_label", "min_names", "allow_domains", "min_failures"}
    )  # fmt: skip
    NEW: ClassVar[frozenset[str]] = frozenset(
        {"enabled", "level", "bands", "timespan_s", "group_by", "severity", "window_s"}
    )

    def __init__(self, log: RulesLog) -> None:
        self.log = log

    def read(self, spec: RuleSpec, options: dict[str, Any]) -> RuleOverride:
        unknown = sorted(set(options) - self.NEW - set(self.BAND_OPTIONS) - self.DROPPED)
        if unknown:
            known = ", ".join(sorted(self.NEW | set(self.BAND_OPTIONS)))
            raise ConfigError(f"options for {spec.id}: unknown {', '.join(unknown)}; known: {known}")
        for name in sorted(set(options) & self.DROPPED):
            message = f"{spec.id}: option {name} no longer exists; copy the rule into your rules folder to change it"
            self.log.event("load", message, level="warning", rule=spec.id)
        data: dict[str, Any] = {}
        level = options.get("level") or options.get("severity")
        bands = dict(options["bands"]) if isinstance(options.get("bands"), dict) else {}
        for name, band in self.BAND_OPTIONS.items():
            if name in options:
                bands[band] = options[name]
        timespan = options.get("timespan_s", options.get("window_s"))
        if spec.correlation is None and (bands or timespan is not None):
            raise ConfigError(f"options for {spec.id}: it has no correlation, so no bands or time window to change")
        if spec.correlation is not None and (bands or "severity" in options):
            bands = {**spec.correlation.bands, **bands}
            if "severity" in options:
                # The old option replaced the rule's severity outright: every band becomes that severity.
                bands = {str(level).lower(): min(bands.values())}
        if bands:
            data["bands"] = bands
        for key, value in (("level", level), ("timespan_s", timespan), ("group_by", options.get("group_by"))):
            if value is not None:
                data[key] = value
        if "enabled" in options:
            data["enabled"] = bool(options["enabled"])
        try:
            return RuleOverride.model_validate(data)
        except ValueError as exc:
            raise ConfigError(f"options for {spec.id}: {str(exc)[:200]}") from None


class RuleCatalogue:
    """All rules from all places, after precedence, settings and compiling."""

    # Rules that run as Python detectors rather than as rule files.
    CORE_EXTRA: ClassVar[dict[str, tuple[str, Severity]]] = {
        "GVA-ING-004": ("First activity in a region", Severity.MEDIUM),
        "GVA-ING-005": ("First use of a write operation by a principal", Severity.LOW),
    }
    CORE_LEVELS: ClassVar[dict[str, Severity]] = {
        "GVA-ING-001": Severity.MEDIUM, "GVA-ING-002": Severity.HIGH, "GVA-ING-003": Severity.LOW,
    }  # fmt: skip

    def __init__(self, settings: Settings, log: RulesLog, compiler: RuleCompiler) -> None:
        self.settings = settings
        self.log = log
        self.compiler = compiler
        self.entries: list[CatalogueEntry] = []
        self.skipped: list[SkipReason] = []
        # Every disabled-rule pattern and per-rule option in force, old triage settings included.
        self.disabled: list[str] = []
        self.overrides: dict[str, dict[str, Any]] = {}
        self.source_stats: dict[str, RuleSourceStats] = {}
        # A lazy catalogue leaves rules uncompiled; the engine compiles those whose log source has data.
        self.lazy = False
        self._late_reasons: dict[str, Counter[str]] = {}

    # -- building --------------------------------------------------------------------------

    @classmethod
    def build(
        cls,
        settings: Settings,
        log: RulesLog,
        extra_dirs: list[Path] | None = None,
        disabled: list[str] | None = None,
        overrides: dict[str, dict[str, Any]] | None = None,
        lazy: bool = False,
    ) -> RuleCatalogue:
        """Load, resolve, switch off and change every rule, and compile them (unless ``lazy``).

        Bad folders or options are a ``ConfigError`` either way. A lazy catalogue leaves compiling to
        ``compile_entry``, so an ingest pays only for rules whose log source it actually has.
        """
        rules, triage = settings.rules, settings.triage
        folders = [Path(item) for item in [*rules.rule_dirs, *(extra_dirs or [])]]
        for folder in folders:
            if not folder.is_dir():
                raise ConfigError(f"rule folder {folder} does not exist")
        compiler = RuleCompiler(FieldCatalog.load(folders))
        compiler.MAX_CORRELATION_ROWS = min(compiler.MAX_CORRELATION_ROWS, rules.max_rows)
        catalogue = cls(settings, log, compiler)
        catalogue.lazy = lazy
        catalogue.disabled = [*triage.disabled_rules, *rules.disabled_rules, *(disabled or [])]
        for layer in (triage.rules, rules.overrides, overrides or {}):
            for name, options in layer.items():
                catalogue.overrides[name] = {**catalogue.overrides.get(name, {}), **options}
        check_settings(catalogue.disabled, catalogue.overrides)
        if not rules.enabled:
            log.event("load", "rules are switched off in settings; no rule files were read")
            return catalogue
        picks = catalogue._resolve(catalogue._load(folders))
        catalogue._finish(picks)
        return catalogue

    def _load(self, folders: list[Path]) -> list[tuple[Origin, RuleSpec, str]]:
        """Every rule of every place as (origin, rule, file), lowest precedence first."""
        registry = LoaderRegistry()
        found: list[tuple[Origin, RuleSpec, str]] = []
        with importlib.resources.as_file(importlib.resources.files("gva.data.rules") / "gva") as pack:
            found += self._bundled(registry, Path(pack))
        found += self._installed(registry)
        for folder in folders:
            provenance = Provenance(
                source_id=LOCAL_SOURCE, source_name="Local rules", license="the rule folder's own",
                credit="the folder's owner", format=RuleFormat.NATIVE,
            )  # fmt: skip
            result = registry.load_dir(folder, provenance)
            found += self._take("local", LOCAL_SOURCE, provenance, result, lambda path, f=folder: str(f / path))
        return found

    def _bundled(self, registry: LoaderRegistry, pack: Path) -> list[tuple[Origin, RuleSpec, str]]:
        base = {"source_id": GVA_SOURCE, "source_name": "GVA rule pack", "license": "MIT", "credit": "GVA authors"}
        native = Provenance(**base, format=RuleFormat.NATIVE)
        sigma = Provenance(**base, format=RuleFormat.SIGMA)
        result = registry.load_dir(
            pack, native, fmt=RuleFormat.NATIVE, include=["**/*.yml", "**/*.yaml"], exclude=["sigma/**"]
        )
        result.extend(registry.load_dir(pack / "sigma", sigma, fmt=RuleFormat.SIGMA))
        return self._take("bundled", GVA_SOURCE, native, result, lambda path: f"bundled:{path}")

    def _installed(self, registry: LoaderRegistry) -> list[tuple[Origin, RuleSpec, str]]:
        manager = SourceManager(self.settings, self.log)
        on = set(manager.enabled_ids(manager.with_user_sources()))
        found: list[tuple[Origin, RuleSpec, str]] = []
        for installed in manager.installed():
            source_id = installed.entry.id
            if source_id not in on:
                self.log.event(
                    "load", f"source {source_id} is installed but switched off", level="debug", source=source_id
                )
                continue
            result = LoadResult()
            saved = manager.cached_specs(installed)
            for position, folder in enumerate(installed.entry.folders):
                loaded = saved[position] if saved else registry.load_dir(
                    installed.folder_root(folder), installed.provenance(folder), fmt=folder.format,
                    include=folder.include, exclude=folder.exclude,
                )  # fmt: skip
                loaded.rules = [
                    self._fitted(spec, folder.fieldmap, folder.logsource, folder.path) for spec in loaded.rules
                ]
                result.extend(loaded)
            stats = self._take_stats(source_id, installed.entry.name, installed.entry.license, installed.commit, result)
            stats.fetched_at = installed.fetched_at
            found += self._entries("source", source_id, result, lambda path, s=source_id: f"{s}:{path}")
        return found

    @staticmethod
    def _fitted(spec: RuleSpec, fieldmap: str | None, logsource: LogSource | None, folder: str) -> RuleSpec:
        """Fill in what the source's folder says for a rule that did not say it itself."""
        changes: dict[str, Any] = {
            "provenance": spec.provenance.model_copy(update={"path": f"{folder}/{spec.provenance.path}"})
        }
        if spec.fieldmap is None and fieldmap:
            changes["fieldmap"] = fieldmap
        if logsource is not None and not any((spec.logsource.product, spec.logsource.service, spec.logsource.category)):
            changes["logsource"] = logsource
        return spec.model_copy(update=changes)

    def _take(
        self, origin: Origin, source_id: str, provenance: Provenance, result: LoadResult, label: Any
    ) -> list[tuple[Origin, RuleSpec, str]]:
        self._take_stats(source_id, provenance.source_name, provenance.license, provenance.commit, result)
        return self._entries(origin, source_id, result, label)

    def _take_stats(
        self, source_id: str, name: str, license_: str, commit: str | None, result: LoadResult
    ) -> RuleSourceStats:
        stats = self.source_stats.setdefault(source_id, RuleSourceStats(source_id=source_id))
        stats.name, stats.license, stats.commit = name, license_, commit
        stats.loaded += len(result.rules)
        stats.skipped += len(result.skipped)
        reasons = Counter(skip.reason.split(":")[0][:80] for skip in result.skipped)
        self.log.event(
            "load", f"{source_id}: {len(result.rules)} rules loaded, {len(result.skipped)} skipped",
            source=source_id,
            loaded=len(result.rules),
            skipped=len(result.skipped),
            reasons=dict(reasons.most_common(10)),
        )  # fmt: skip
        return stats

    def _entries(
        self, origin: Origin, source_id: str, result: LoadResult, label: Any
    ) -> list[tuple[Origin, RuleSpec, str]]:
        for skip in result.skipped:
            self.skipped.append(skip.model_copy(update={"where": f"{source_id}:{skip.where}"}))
            self.log.detail("skip", f"{source_id}: {skip.where}: {skip.reason}", source=source_id,
                            rule=skip.rule_id, stage=skip.stage)  # fmt: skip
        return [(origin, spec, label(spec.provenance.path)) for spec in result.rules]

    # -- precedence ------------------------------------------------------------------------

    def _resolve(self, found: list[tuple[Origin, RuleSpec, str]]) -> list[CatalogueEntry]:
        """One rule per id: the higher place wins, then ``replaces`` removes the rules it stands in for."""
        chosen: dict[str, CatalogueEntry] = {}
        for origin, spec, file in found:
            prior = chosen.get(spec.id)
            if prior is None:
                chosen[spec.id] = CatalogueEntry(spec=spec, origin=origin, file=file)
            elif RANK[origin] > RANK[prior.origin]:
                chosen[spec.id] = CatalogueEntry(
                    spec=spec, origin=origin, file=file, replaced=[*prior.replaced, spec.id]
                )
                self.log.event("replace", f"{spec.id}: {file} replaces {prior.file}", source=spec.provenance.source_id)
            else:
                self._drop(spec, f"duplicate rule id; kept {prior.file}", file)
        for entry in list(chosen.values()):
            target = entry.spec.replaces
            if not target:
                continue
            victims = [other for other in chosen.values() if other is not entry and target in other.spec.answers_to()]
            if not victims:
                self.log.event("replace", f"{entry.spec.id} replaces {target}, which is not loaded", level="warning")
            for other in victims:
                if RANK[other.origin] > RANK[entry.origin]:
                    self.log.event(
                        "replace",
                        f"{entry.spec.id} cannot replace {other.spec.id} from a higher place",
                        level="warning",
                    )
                    continue
                del chosen[other.spec.id]
                entry.replaced.append(other.spec.id)
                self.log.event(
                    "replace",
                    f"{entry.file} replaces {other.spec.id} ({other.file})",
                    source=entry.spec.provenance.source_id,
                )
        return list(chosen.values())

    def _drop(self, spec: RuleSpec, reason: str, file: str, stage: Literal["parse", "compile"] = "parse") -> None:
        self.skipped.append(SkipReason(where=file, rule_id=spec.id, stage=stage, reason=reason))
        self._note_late(spec.provenance.source_id, spec.id, reason)

    # -- settings and compiling ------------------------------------------------------------

    def _finish(self, picks: list[CatalogueEntry]) -> None:
        reader = OverrideReader(self.log)
        minimum = Severity.parse(self.settings.rules.min_level)
        matched: Counter[str] = Counter()
        for entry in picks:
            spec = entry.spec
            reason = self._off_by_list(spec, matched)
            for pattern, options in self.overrides.items():
                if pattern in self.core_ids() or not spec.matches(pattern):
                    continue
                matched[pattern] += 1
                change = reader.read(spec, options)
                try:
                    spec = spec.with_override(change)
                except ValueError as exc:
                    raise ConfigError(f"options for {pattern}: {str(exc)[:200]}") from None
                if change.enabled is False:
                    reason = reason or "switched off in the rule options"
            entry.spec = spec
            if not reason and spec.level < minimum:
                reason = f"below the lowest level that runs ({minimum.name.lower()})"
            self._compile(entry, reason)
            self.entries.append(entry)
        for pattern in [*self.disabled, *self.overrides]:
            if pattern not in self.core_ids() and not matched[pattern]:
                self.log.event("load", f"setting '{pattern}' matches no loaded rule", level="warning")
        if self.lazy:
            self._flush_late()
        else:
            self.compile_all()

    def _flush_late(self) -> None:
        """Write the one-line summary per source of rules dropped since the last one."""
        for source_id, reasons in self._late_reasons.items():
            self.log.event(
                "skip", f"{source_id}: {sum(reasons.values())} rules dropped after loading",
                source=source_id, skipped=sum(reasons.values()), reasons=dict(reasons.most_common(10)),
            )  # fmt: skip
        self._late_reasons.clear()

    def compile_all(self) -> None:
        """Compile every rule still pending (``gva rules list/show/check`` need them all)."""
        for entry in self.entries:
            if entry.pending:
                self.compile_entry(entry)
        self.finish_compiling()

    def finish_compiling(self) -> None:
        """Log the per-source summaries of rules that could not compile, and how many rules can run."""
        self._flush_late()
        self.log.event(
            "load", f"{sum(e.compiled is not None for e in self.entries)} rules can run", count=len(self.entries)
        )

    def _off_by_list(self, spec: RuleSpec, matched: Counter[str]) -> str:
        """Why settings switch this rule off, or an empty string. ``sigma`` keeps its old meaning."""
        triage_off = not self.settings.triage.enabled and spec.provenance.source_id == GVA_SOURCE and spec.family
        reason = "switched off by [settings.triage]" if triage_off else ""
        for pattern in self.disabled:
            old_sigma = pattern.strip().lower() == "sigma"
            if (
                old_sigma
                and spec.provenance.format is RuleFormat.SIGMA
                and spec.provenance.source_id in (GVA_SOURCE, LOCAL_SOURCE)
            ):
                hit = True
            else:
                hit = spec.matches(pattern)
            if hit:
                matched[pattern] += 1
                reason = reason or f"switched off by '{pattern}'"
        return reason

    def _compile(self, entry: CatalogueEntry, reason: str) -> None:
        stats = self.source_stats[entry.spec.provenance.source_id]
        if reason:
            entry.enabled, entry.reason = False, reason
            stats.disabled += 1
            return
        if self.lazy and self.compiler.catalog.resolve(entry.spec.logsource) is not None:
            entry.pending = True
            return
        self.compile_entry(entry)

    def compile_entry(self, entry: CatalogueEntry) -> None:
        """Compile one chosen rule; a rule that cannot run is recorded and logged like any other skip."""
        entry.pending = False
        try:
            entry.compiled = self.compiler.compile(entry.spec)
        except RuleSkipped as skipped:
            self._fail(entry, skipped.stage, skipped.reason)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            self._fail(entry, "compile", f"{type(exc).__name__}: {str(exc)[:200]}")

    def _fail(self, entry: CatalogueEntry, stage: Any, reason: str) -> None:
        entry.reason = f"cannot run: {reason}"
        self.skipped.append(SkipReason(where=entry.file, rule_id=entry.spec.id, stage=stage, reason=reason))
        self._note_late(entry.spec.provenance.source_id, entry.spec.id, f"cannot run: {reason}", stage)

    def _note_late(self, source_id: str, rule_id: str, reason: str, stage: str = "parse") -> None:
        """Count a rule dropped after loading (duplicate id, cannot compile); the one-line summary comes later."""
        self.source_stats[source_id].skipped += 1
        self._late_reasons.setdefault(source_id, Counter())[reason.split(":")[0][:80]] += 1
        self.log.detail("skip", f"{rule_id}: {reason}", source=source_id, rule=rule_id, stage=stage)

    @classmethod
    def core_ids(cls) -> set[str]:
        """Ids of the rules that run as Python detectors.

        Their settings are read by ``core_enabled`` and ``core_options``.
        """
        return set(CORE_RULES) | set(cls.CORE_EXTRA)

    # -- reading ---------------------------------------------------------------------------

    def get(self, rule_id: str) -> CatalogueEntry | None:
        """The winning entry for an id (or its ``gva:`` form), or None."""
        wanted = rule_id.strip()
        for entry in self.entries:
            if wanted in entry.spec.answers_to():
                return entry
        return None

    def describe(self) -> list[dict[str, Any]]:
        """One row per rule, for ``gva rules list`` and ``gva ingest --list-rules``; includes GVA-ING-001 to 005."""
        rows: list[dict[str, Any]] = []
        for entry in self.entries:
            spec = entry.spec
            options: dict[str, Any] = {}
            if spec.provenance.source_id == GVA_SOURCE:
                options["level"] = spec.level.name.lower()
                if spec.correlation is not None:
                    options["timespan_s"] = spec.correlation.timespan_s
                    options["bands"] = dict(spec.correlation.bands)
            rows.append(
                {
                    "id": spec.id,
                    "title": spec.title,
                    "level": spec.level.name.lower(),
                    "source": spec.provenance.source_id,
                    "format": spec.provenance.format.value,
                    "enabled": entry.enabled and entry.compiled is not None,
                    "logsource": spec.logsource.label(),
                    **({"options": options} if options else {}),
                }
            )
        rows.extend(self._core_rows())
        return rows

    def _core_rows(self) -> list[dict[str, Any]]:
        rows = []
        for rule_id, (title, defaults) in CORE_RULES.items():
            rows.append(self._core_row(rule_id, title, self.CORE_LEVELS[rule_id], defaults, "aws/*/*"))
        for rule_id, (title, level) in self.CORE_EXTRA.items():
            rows.append(self._core_row(rule_id, title, level, {}, "*/*/*"))
        return rows

    def _core_row(
        self, rule_id: str, title: str, level: Severity, defaults: dict[str, Any], logsource: str
    ) -> dict[str, Any]:
        from gva.ingest.triage import core_enabled

        given = {k: v for k, v in self.overrides.get(rule_id, {}).items() if k in defaults}
        return {
            "id": rule_id, "title": title, "level": level.name.lower(), "source": GVA_SOURCE, "format": "python",
            "enabled": core_enabled(rule_id, self.disabled, self.overrides), "logsource": logsource,
            "options": {**defaults, **given},
        }  # fmt: skip

    def source_ids(self) -> Iterable[str]:
        return self.source_stats.keys()
