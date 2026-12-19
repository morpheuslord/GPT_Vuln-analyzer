"""Say what an ingest run actually analysed, so a result with no findings can be understood.

``ingest_coverage`` turns an ``IngestObservation`` into the report's ``Coverage``: where the
logs came from and as whom, how many objects were listed, read and passed over (and why), how
many bytes and records, which formats, the event time range, what each detector could see and
found, whether automapping was used, and a few short masked example lines. It is pure: the same
observation always gives the same coverage.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from gva.core.evidence import Coverage, CoverageItem
from gva.ingest.sources import SKIP_KEY_DATE, SKIP_OLDER

if TYPE_CHECKING:
    from gva.ingest.tool import IngestObservation

__all__ = ["human_bytes", "ingest_coverage"]

_ITEM_CHARS = 300
# Reasons that mean "older than the window" rather than "could not be read".
_AGE_REASONS = frozenset({SKIP_OLDER, SKIP_KEY_DATE})
_KINDS = {"s3": ("S3 object", "S3 objects"), "gs": ("GCS object", "GCS objects"), "az": ("blob", "blobs")}


def human_bytes(size: int) -> str:
    """``12345678`` -> ``12.3 MB`` (decimal units, as cloud consoles show sizes)."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{size} B"  # pragma: no cover - the loop always returns


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number:,} {one if number == 1 else (many or one + 's')}"


def _short(moment: datetime) -> str:
    return f"{moment.day} {moment:%b %H:%M}"


def _long(moment: datetime) -> str:
    return f"{moment:%Y-%m-%d %H:%M}"


def _reasons(counts: dict[str, int]) -> str:
    return "; ".join(f"{reason}: {number:,}" for reason, number in sorted(counts.items(), key=lambda kv: -kv[1]))


def _item(label: str, value: str) -> CoverageItem:
    return CoverageItem(label=label[:80], value=value[:_ITEM_CHARS])


def _kind(uri: str) -> tuple[str, str]:
    scheme = uri.split("://", 1)[0].lower() if "://" in uri else ""
    return _KINDS.get(scheme, ("file", "files"))


def ingest_coverage(obs: IngestObservation) -> Coverage:
    """The coverage section of one ingest report."""
    one, many = _kind(obs.uri)
    where = obs.source or obs.uri
    items: list[CoverageItem] = [_item("source", where)]
    if obs.identity:
        items.append(_item("read as", obs.identity))
    if obs.window_since or obs.window_until:
        start = f"from {_long(obs.window_since)} UTC" if obs.window_since else "from the beginning"
        end = f"to {_long(obs.window_until)} UTC" if obs.window_until else "to now"
        items.append(_item("time window", f"{start} {end}"))

    listed_text = _count(obs.objects_listed, one, many)
    if not obs.unread_counted_all:
        listed_text += " (listing stopped early; there may be more)"
    items.append(_item(f"{many} listed", listed_text))
    more = "" if obs.unread_counted_all else "+"
    items.append(_item(f"{many} read", f"{obs.objects_read:,} of {obs.objects_listed:,}{more}"))
    skipped = dict(obs.objects_skipped)
    if obs.objects_unread:
        limit = _limit_reason(obs.stopped_reason)
        skipped[f"not read: {limit}"] = obs.objects_unread
    if skipped:
        items.append(_item(f"{many} not read", _reasons(skipped)))
    if obs.folders_pruned:
        items.append(_item("date folders not listed", f"{obs.folders_pruned:,} (wholly outside the time window)"))
    if obs.object_problems:
        items.append(_item(f"{many} with problems", _reasons(obs.object_problems)))
    items.append(_item("bytes read", human_bytes(obs.bytes_read)))

    formats = sorted(obs.formats.items(), key=lambda kv: (-kv[1].objects, kv[0]))
    if formats:
        parts = []
        for name, stats in formats:
            text = f"{name} ({_count(stats.objects, one, many)}"
            if not obs.preview:
                text += f", {_count(stats.records, 'record')}"
            parts.append(text + ")")
        items.append(_item("formats", ", ".join(parts)))

    if obs.preview:
        items.append(_item("records", "not parsed: a format-only dry run (set dry_run_detect to analyse records)"))
    else:
        items.append(_item("records parsed", f"{obs.records:,}"))
        kept = sum(stats.records for stats in obs.formats.values())
        stored = "0 (dry run: analysed in a throwaway store, then deleted)" if obs.dry_run else f"{kept:,}"
        items.append(_item("records stored", stored))
        dropped = {
            "outside the time window": obs.records_outside_window,
            "parse errors": obs.parse_errors,
            "time could not be read (kept, unmapped)": obs.records_time_invalid,
        }
        dropped = {reason: number for reason, number in dropped.items() if number}
        if dropped:
            items.append(_item("records dropped or unmapped", _reasons(dropped)))
    if obs.first_event and obs.last_event:
        items.append(_item("event time range", f"{_long(obs.first_event)} to {_long(obs.last_event)} UTC"))

    total_hits = sum(run.hits for run in obs.detectors)
    for run in obs.detectors:
        items.append(_item(f"detector: {run.name}", f"{_count(run.hits, 'hit')}; {run.note}"))
    if obs.rule_sources and all(stats.source_id in ("gva", "local") for stats in obs.rule_sources):
        items.append(
            _item(
                "rule sources",
                "only GVA's bundled rules ran; run `gva rules update` to add SigmaHQ and OWASP CRS rules",
            )
        )
    blind = _blind_formats(obs)
    if blind:
        items.append(
            _item(
                "not covered by any detector",
                f"{', '.join(blind)} records were counted and sampled, but no detection rule reads them, "
                "so no finding can come from them",
            )
        )
    items.append(_item("automap", _automap(obs)))

    empty = _empty_reason(obs, one, many, where)
    summary = _summary(obs, one, many, where, total_hits, blind)
    return Coverage(
        summary=summary,
        items=items,
        sample=list(obs.samples),
        empty_reason=empty,
        stored=not obs.dry_run,
    )


def _limit_reason(reason: str | None) -> str:
    if not reason:
        return "the run stopped early"
    if reason.startswith("reached max_objects="):
        return f"over the max-objects limit ({int(reason.split('=', 1)[1]):,})"
    if reason.startswith("reached max_bytes="):
        return f"over the max-bytes limit ({human_bytes(int(reason.split('=', 1)[1]))})"
    if reason.startswith("reached max_total_decompressed="):
        return f"over the decompressed-size limit ({human_bytes(int(reason.split('=', 1)[1]))})"
    return reason


def _blind_formats(obs: IngestObservation) -> list[str]:
    """Formats that were read when every detector had nothing to look at."""
    if obs.preview or not obs.detectors or obs.records == 0:
        return []
    if any(run.records for run in obs.detectors):
        return []
    return sorted(name for name, stats in obs.formats.items() if stats.records)


def _automap(obs: IngestObservation) -> str:
    state = obs.automap_state or "off"
    if not obs.automap:
        unknown = obs.formats.get("unknown")
        if unknown is None:
            return f"not needed: every object had a known format; automap {state}"
        return f"{state}; {_count(unknown.objects, 'object')} of unknown format stored as raw lines"
    mapped = sum(1 for note in obs.automap if note.spec)
    return f"{state}; tried on {_count(len(obs.automap), 'object')}, {mapped:,} mapped"


def _empty_reason(obs: IngestObservation, one: str, many: str, where: str) -> str | None:
    if obs.objects_read == 0 and not obs.objects_unread:
        if obs.objects_listed == 0 and not obs.folders_pruned:
            return f"no {many} under {where}"
        too_old = sum(number for reason, number in obs.objects_skipped.items() if reason in _AGE_REASONS)
        if too_old == obs.objects_listed:
            if obs.window_since is not None and obs.window_until is None:
                window = f"newer than {_long(obs.window_since)} UTC"
            else:
                window = "in the time window"
            detail = f"{_count(too_old, one, many)} listed, all outside it" if too_old else "older date folders"
            return f"no {many} {window} under {where} ({detail})"
    if obs.objects_read == 0:
        reasons = dict(obs.objects_skipped)
        if obs.objects_unread:
            reasons[f"not read: {_limit_reason(obs.stopped_reason)}"] = obs.objects_unread
        return f"{_count(obs.objects_listed, one, many)} listed under {where}, none read ({_reasons(reasons)})"
    if obs.preview:
        return None
    known = {name: stats for name, stats in obs.formats.items() if name != "unknown"}
    if obs.records == 0:
        if not known:
            return f"{_count(obs.objects_read, one, many)} read but none matched a known log format"
        return f"{_count(obs.objects_read, one, many)} read but they held no records"
    if obs.records_outside_window and obs.records_outside_window == obs.records:
        return f"{obs.records:,} records parsed, all outside the time window"
    return None


def _summary(obs: IngestObservation, one: str, many: str, where: str, hits: int, blind: list[str]) -> str:
    listed = f"{obs.objects_listed:,}{'+' if not obs.unread_counted_all else ''}"
    head = f"Read {obs.objects_read:,} of {listed} {many if obs.objects_listed != 1 else one} "
    head += f"({human_bytes(obs.bytes_read)}) from {where}"
    parts: list[str] = []
    if obs.preview:
        names = ", ".join(f"{name} ({stats.objects:,})" for name, stats in sorted(obs.formats.items()))
        parts.append(f"formats {names}" if names else "no format recognised")
        parts.append("records not parsed and no detectors run (format-only dry run)")
    else:
        kept = obs.records - obs.records_outside_window
        names = ", ".join(name for name, stats in sorted(obs.formats.items()) if stats.records) or "no"
        records = f"{kept:,} {names} records"
        if obs.first_event and obs.last_event:
            records += f" from {_short(obs.first_event)} to {_short(obs.last_event)} UTC"
        parts.append(records)
        if obs.detectors:
            detectors = f"{len(obs.detectors)} detectors ran, {_count(hits, 'hit')}"
            if blind:
                detectors += f" (none reads {', '.join(blind)} records)"
            parts.append(detectors)
    if obs.dry_run:
        parts.append("dry run, nothing stored")
    text = f"{head}: {'; '.join(parts)}"
    if obs.objects_read == 0:
        reason = _empty_reason(obs, one, many, where)
        text = f"Nothing analysed: {reason}" if reason else text
    return text[:600]
