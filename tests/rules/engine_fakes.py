"""Helpers for the catalogue and engine tests: settings, rule files, installed sources and a small event store."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gva.ingest.store import EventStore, StoredRecord
from gva.rules.audit import RulesLog
from gva.rules.catalogue import RuleCatalogue
from gva.rules.engine import RuleEngine
from gva.rules.sources import InstalledSource
from gva.settings import RulesSettings, Settings, TriageSettings
from tests.rules.sources_fakes import COMMIT_A, ENTRY_DATA, make_entry


def settings(**rules: Any) -> Settings:
    """Settings with the given ``[settings.rules]`` values; the data dir is the per-test one."""
    triage = rules.pop("triage", None)
    return Settings(rules=RulesSettings(**rules), **({"triage": TriageSettings(**triage)} if triage else {}))


def rule(local_id: str, **changes: Any) -> dict[str, Any]:
    """A native GVA rule on web logs (404 responses). ``changes`` replace or add fields."""
    data: dict[str, Any] = {
        "gva": 1,
        "id": local_id,
        "title": f"rule {local_id}",
        "author": "Ann Author",
        "level": "medium",
        "logsource": {"product": "gva", "category": "web"},
        "fieldmap": "gva",
        "detection": {"selection": {"code": 404}, "condition": "selection"},
    }
    data.update(changes)
    return data


def write_rules(folder: Path, *rules: dict[str, Any]) -> Path:
    """One JSON rule file per rule in ``folder``."""
    folder.mkdir(parents=True, exist_ok=True)
    for item in rules:
        (folder / f"{item['id']}.json").write_text(json.dumps(item), encoding="utf-8")
    return folder


def install_source(config: Settings, files: dict[str, str], **entry: Any) -> InstalledSource:
    """Put a source on disk the way ``gva rules update`` leaves it. ``config`` must list it in ``rules.sources``."""
    made = make_entry(**entry)
    root = config.rules.dir(config) / "sources" / made.id / COMMIT_A[:12]
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    installed = InstalledSource(
        entry=made, commit=COMMIT_A, archive_sha256="0" * 64, fetched_at=datetime(2026, 12, 1, tzinfo=UTC),
        root=root, files_kept=len(files),
    )  # fmt: skip
    (root / "manifest.json").write_text(installed.model_dump_json(), encoding="utf-8")
    return installed


def source_settings(**rules: Any) -> Settings:
    """Settings that know the demo source from ``sources_fakes``."""
    return settings(sources=[ENTRY_DATA], **rules)


def log_for(tmp_path: Path) -> RulesLog:
    return RulesLog(tmp_path / "rules-log" / "rules.log")


def build(
    tmp_path: Path, config: Settings | None = None, folders: list[Path] | None = None, **kwargs: Any
) -> RuleCatalogue:
    return RuleCatalogue.build(config or settings(), log_for(tmp_path), extra_dirs=folders, **kwargs)


def make_store(tmp_path: Path, records: list[StoredRecord]) -> EventStore:
    path = tmp_path / f"{uuid.uuid4().hex}.duckdb"
    with EventStore(path) as writer:
        writer.add(records)
    return EventStore(path, read_only=True)


def engine_for(catalogue: RuleCatalogue, log: RulesLog, **changes: Any) -> RuleEngine:
    options = {"max_rows": 1_000_000, "time_budget_s": 0, "query_timeout_s": 60, **changes}
    return RuleEngine(catalogue, catalogue.compiler, log, **options)
