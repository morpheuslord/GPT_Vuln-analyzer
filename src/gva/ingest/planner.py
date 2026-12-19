"""Plan which prefixes to list, from date partitions in the key layout and a time window.

Cloud log buckets are laid out by date (CloudTrail ``.../CloudTrail/<region>/YYYY/MM/DD/``,
Azure ``y=YYYY/m=MM/d=DD/h=HH``, GCS exports ``YYYY/MM/DD``, Hive-style
``year=YYYY/month=MM/day=DD`` for Parquet flow logs). Listing a whole bucket to find
yesterday's files is slow and expensive, so the planner walks the "folders" above the dates
(accounts, services, regions) and keeps only the days that overlap the window.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from gva.errors import ConfigError, GVAError

ListChildren = Callable[[str], Awaitable[list[str]]]

# Folders that hold no log records (CloudTrail digest files are signatures, not events).
_SKIPPED_SEGMENTS = frozenset({"CloudTrail-Digest"})
_MAX_DEPTH = 12
_MAX_SEGMENT = 1024
_WINDOW = re.compile(r"^(\d{1,9})([mhdw])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}

# One date component in a key segment: (kind, regex).
_DATE_SEGMENTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ymd", re.compile(r"^(?:dt=|date=)?(\d{4})-(\d{2})-(\d{2})$")),
    ("year", re.compile(r"^(?:y=|year=)?(\d{4})$")),
    ("month", re.compile(r"^(?:m=|month=)?(\d{2})$")),
    ("day", re.compile(r"^(?:d=|day=)?(\d{2})$")),
)
_KEY_DATE = re.compile(
    r"(?:^|/)(?:(?P<y>\d{4})/(?P<m>\d{2})/(?P<d>\d{2})(?:/(?P<h>\d{2})(?=/))?"
    r"|y=(?P<ay>\d{4})/m=(?P<am>\d{2})/d=(?P<ad>\d{2})(?:/h=(?P<ah>\d{2}))?"
    r"|year=(?P<hy>\d{4})/month=(?P<hm>\d{2})/day=(?P<hd>\d{2})(?:/hour=(?P<hh>\d{2}))?"
    r"|(?:dt=|date=)?(?P<dy>\d{4})-(?P<dm>\d{2})-(?P<dd>\d{2}))(?:/|$)"
)
# The delivery time AWS writes into file names: CloudTrail, VPC Flow and ELB use
# ``..._20261218T0805Z_...``; S3 server access logs are named ``2026-12-18-08-05-12-<hex>``.
_KEY_STAMP = re.compile(r"_(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})Z(?:[_.]|$)")
_ACCESS_STAMP = re.compile(r"(?:^|/)(\d{4})-(\d{2})-(\d{2})-(\d{2})-(\d{2})-\d{2}-[0-9A-F]{16}$")
# Records in a delivered file are older than its stamp; this much slack covers clock skew.
STAMP_SLACK = timedelta(hours=1)


@dataclass(frozen=True)
class _Partial:
    """How much of a date the path so far has fixed."""

    year: int | None = None
    month: int | None = None

    def span(self) -> tuple[datetime, datetime] | None:
        if self.year is None:
            return None
        if self.month is None:
            return _utc(self.year, 1, 1), _utc(self.year + 1, 1, 1)
        end = _utc(self.year + 1, 1, 1) if self.month == 12 else _utc(self.year, self.month + 1, 1)
        return _utc(self.year, self.month, 1), end


def _utc(year: int, month: int, day: int, hour: int = 0) -> datetime:
    return datetime(year, month, day, hour, tzinfo=UTC)


def _overlaps(start: datetime, end: datetime, since: datetime | None, until: datetime | None) -> bool:
    return (since is None or end > since) and (until is None or start <= until)


class KeyPlanner:
    """Turns a root prefix plus a window into the prefixes worth listing.

    When the layout has no date partitions, or expanding it would need more than
    ``max_prefixes`` listings, the plan falls back to ``[root]`` (listing everything and
    filtering by modification time) and says why in ``warnings``.
    """

    def __init__(self, max_prefixes: int = 10_000) -> None:
        self.max_prefixes = max_prefixes
        self.warnings: list[str] = []
        # Date folders left out because they lie wholly outside the window (never listed).
        self.pruned = 0

    async def plan(
        self, root: str, since: datetime | None, until: datetime | None, list_children: ListChildren
    ) -> list[str]:
        """Return the sorted prefixes to list (``[root]`` when there is no window)."""
        if since is not None and until is not None and since > until:
            raise ConfigError("the time window starts after it ends (since > until)")
        if since is None and until is None:
            return [root]
        planned: list[str] = []
        found_dates = False
        pending: list[tuple[str, _Partial, int]] = [(root, _Partial(), 0)]
        listings = 0
        while pending:
            prefix, partial, depth = pending.pop()
            listings += 1
            if listings + len(pending) + len(planned) > self.max_prefixes:
                self.warnings.append(f"the date layout needs more than max_prefixes={self.max_prefixes} listings")
                return [root]
            try:
                children = await list_children(prefix)
            except (GVAError, OSError, ValueError, RuntimeError) as exc:  # listing everything is still correct
                self.warnings.append(f"could not plan by date ({type(exc).__name__}); listing everything")
                return [root]
            for child in sorted(children, reverse=True):
                if child == prefix + "/" and depth < _MAX_DEPTH:
                    # A root given without its trailing slash ("AWSLogs"): step into the folder itself.
                    pending.append((child, partial, depth + 1))
                    continue
                segment = self._segment(prefix, child)
                if segment is None or segment in _SKIPPED_SEGMENTS:
                    continue
                step = self._date_step(segment, partial)
                if step is None:
                    if partial.year is None and depth < _MAX_DEPTH:
                        pending.append((child, partial, depth + 1))
                    continue
                found_dates = True
                if isinstance(step, tuple):  # a whole day is fixed: list from here
                    if _overlaps(step[0], step[1], since, until):
                        planned.append(child)
                    else:
                        self.pruned += 1
                    continue
                span = step.span()
                if span is not None and _overlaps(span[0], span[1], since, until):
                    pending.append((child, step, depth + 1))
                else:
                    self.pruned += 1
        if not found_dates:
            return [root]
        return sorted(planned)

    @staticmethod
    def _segment(prefix: str, child: str) -> str | None:
        """The last path segment of ``child``, or None when the name is not a sane child of ``prefix``."""
        if not child.startswith(prefix) or not child.endswith("/"):
            return None
        segment = child[len(prefix) : -1]
        if not segment or "/" in segment or segment in {".", ".."} or len(segment) > _MAX_SEGMENT:
            return None
        return segment

    @staticmethod
    def _date_step(segment: str, partial: _Partial) -> _Partial | tuple[datetime, datetime] | None:
        """Read one date component; a full day returns its (start, end) span."""
        for kind, pattern in _DATE_SEGMENTS:
            match = pattern.match(segment)
            if match is None:
                continue
            try:
                if kind == "ymd" and partial.year is None:
                    year, month, day = (int(g) for g in match.groups())
                    start = _utc(year, month, day)
                    return start, start + timedelta(days=1)
                if kind == "year" and partial.year is None and 1970 <= int(match[1]) <= 2200:
                    return _Partial(year=int(match[1]))
                if kind == "month" and partial.year is not None and partial.month is None and 1 <= int(match[1]) <= 12:
                    return _Partial(year=partial.year, month=int(match[1]))
                if kind == "day" and partial.year is not None and partial.month is not None:
                    start = _utc(partial.year, partial.month, int(match[1]))
                    return start, start + timedelta(days=1)
            except ValueError:  # 2026/02/31 and friends
                return None
        return None

    @staticmethod
    def key_time(key: str) -> datetime | None:
        """The partition date (and hour, when present) a key belongs to, or None."""
        for match in _KEY_DATE.finditer(key):
            groups = match.groupdict()
            year = groups["y"] or groups["ay"] or groups["hy"] or groups["dy"]
            month = groups["m"] or groups["am"] or groups["hm"] or groups["dm"]
            day = groups["d"] or groups["ad"] or groups["hd"] or groups["dd"]
            hour = groups["h"] or groups["ah"] or groups["hh"] or "0"
            try:
                return _utc(int(year), int(month), int(day), int(hour))
            except (TypeError, ValueError):
                continue
        return None

    @staticmethod
    def key_stamp(key: str) -> datetime | None:
        """The delivery time written into an AWS log file name, or None."""
        name = key.rsplit("/", 1)[-1]
        match = _KEY_STAMP.search(name) or _ACCESS_STAMP.search(key)
        if match is None:
            return None
        try:
            year, month, day, hour, minute = (int(part) for part in match.groups())
            return datetime(year, month, day, hour, minute, tzinfo=UTC)
        except ValueError:
            return None

    @classmethod
    def key_in_window(cls, key: str, since: datetime | None, until: datetime | None) -> bool:
        """False when the key's partition day lies wholly outside the window, or its file was
        delivered (by the time in its name) well before ``since``."""
        moment = cls.key_time(key)
        if moment is not None:
            day_start = moment.replace(hour=0)
            if not _overlaps(day_start, day_start + timedelta(days=1), since, until):
                return False
        delivered = cls.key_stamp(key) if since is not None else None
        return not (since is not None and delivered is not None and delivered + STAMP_SLACK < since)

    @staticmethod
    def parse_window(text: str | None, now: datetime) -> datetime | None:
        """Read ``"24h"``, ``"7d"``, ``"30m"``, ``"2w"`` (relative to ``now``) or an ISO 8601 date/time."""
        if text is None:
            return None
        value = text.strip()
        relative = _WINDOW.match(value)
        if relative:
            amount = int(relative[1])
            if amount <= 0:
                raise ConfigError(f"time window must be positive: {text!r}")
            try:
                return now - timedelta(**{_UNITS[relative[2]]: amount})
            except OverflowError as exc:
                raise ConfigError(f"time window is too large: {text!r}") from exc
        try:
            moment = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ConfigError(f"cannot read time {text!r}: use 24h, 7d, 30m, 2w or an ISO date") from exc
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC)
