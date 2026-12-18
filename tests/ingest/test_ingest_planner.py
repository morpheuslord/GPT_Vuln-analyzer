"""KeyPlanner: turn a root prefix and a time window into the few prefixes worth listing."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

from gva.errors import ConfigError
from gva.ingest.planner import KeyPlanner


class FakeTree:
    """A pretend bucket: a set of "folder" prefixes, with a call counter."""

    def __init__(self, prefixes: list[str]) -> None:
        self.dirs: set[str] = set()
        for prefix in prefixes:
            parts = prefix.strip("/").split("/")
            for i in range(1, len(parts) + 1):
                self.dirs.add("/".join(parts[:i]) + "/")
        self.calls = 0

    async def children(self, prefix: str) -> list[str]:
        self.calls += 1
        depth = prefix.count("/")
        return sorted(d for d in self.dirs if d.startswith(prefix) and d.count("/") == depth + 1)


def days(start: date, count: int) -> list[str]:
    return [(start + timedelta(days=i)).strftime("%Y/%m/%d") for i in range(count)]


def utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)


async def test_no_since_returns_root() -> None:
    tree = FakeTree(["AWSLogs/1/CloudTrail/us-east-1/2026/12/16"])
    assert await KeyPlanner().plan("AWSLogs/", None, None, tree.children) == ["AWSLogs/"]
    assert tree.calls == 0


async def test_cloudtrail_layout_expands_accounts_regions_days() -> None:
    base = "AWSLogs/111122223333/CloudTrail"
    tree = FakeTree(
        [f"{base}/{region}/{d}" for region in ("eu-west-1", "us-east-1") for d in days(date(2026, 12, 14), 3)]
        + [f"AWSLogs/111122223333/CloudTrail-Digest/us-east-1/{d}" for d in days(date(2026, 12, 14), 3)]
    )
    plan = await KeyPlanner().plan("AWSLogs/", utc(2026, 12, 15, 6), None, tree.children)
    assert plan == [
        f"{base}/eu-west-1/2026/12/15/",
        f"{base}/eu-west-1/2026/12/16/",
        f"{base}/us-east-1/2026/12/15/",
        f"{base}/us-east-1/2026/12/16/",
    ]


async def test_org_trail_extra_segment() -> None:
    tree = FakeTree([f"AWSLogs/o-abc123/111/CloudTrail/us-east-1/{d}" for d in days(date(2026, 12, 15), 2)])
    plan = await KeyPlanner().plan("", utc(2026, 12, 16), None, tree.children)
    assert plan == ["AWSLogs/o-abc123/111/CloudTrail/us-east-1/2026/12/16/"]


async def test_azure_hour_layout() -> None:
    root = "insights-activity-logs/resourceId=/SUBSCRIPTIONS/S1"
    tree = FakeTree([f"{root}/y=2026/m=12/d={d:02}/h=05/m=00" for d in (14, 15, 16)])
    plan = await KeyPlanner().plan(f"{root}/", utc(2026, 12, 15), None, tree.children)
    assert plan == [f"{root}/y=2026/m=12/d=15/", f"{root}/y=2026/m=12/d=16/"]


async def test_month_boundary_and_leap_day() -> None:
    tree = FakeTree([f"logs/{d}" for d in days(date(2028, 2, 27), 4)])
    plan = await KeyPlanner().plan("logs/", utc(2028, 2, 29), utc(2028, 3, 1, 12), tree.children)
    assert plan == ["logs/2028/02/29/", "logs/2028/03/01/"]


async def test_dashed_date_segments() -> None:
    tree = FakeTree(["exports/2026-12-14", "exports/2026-12-16"])
    assert await KeyPlanner().plan("exports/", utc(2026, 12, 15), None, tree.children) == ["exports/2026-12-16/"]


async def test_until_bounds_upper() -> None:
    tree = FakeTree([f"l/{d}" for d in days(date(2026, 12, 10), 7)])
    plan = await KeyPlanner().plan("l/", utc(2026, 12, 11), utc(2026, 12, 12, 23, 59), tree.children)
    assert plan == ["l/2026/12/11/", "l/2026/12/12/"]


async def test_since_after_until_config_error() -> None:
    with pytest.raises(ConfigError):
        await KeyPlanner().plan("l/", utc(2026, 12, 12), utc(2026, 12, 11), FakeTree([]).children)


async def test_unknown_layout_falls_back_to_root() -> None:
    tree = FakeTree(["app/web/blue", "app/db/green"])
    assert await KeyPlanner().plan("app/", utc(2026, 1, 1), None, tree.children) == ["app/"]


async def test_window_with_no_matching_days_plans_nothing() -> None:
    tree = FakeTree([f"l/{d}" for d in days(date(2020, 1, 1), 3)])
    assert await KeyPlanner().plan("l/", utc(2026, 1, 1), None, tree.children) == []


async def test_max_prefixes_cap_warns_and_falls_back() -> None:
    tree = FakeTree([f"AWSLogs/1/CloudTrail/r{i}/2026/12/16" for i in range(300)])
    planner = KeyPlanner(max_prefixes=50)
    assert await planner.plan("AWSLogs/", utc(2026, 12, 16), None, tree.children) == ["AWSLogs/"]
    assert any("max_prefixes" in w for w in planner.warnings)


async def test_hostile_children_names_ignored() -> None:
    async def children(prefix: str) -> list[str]:
        if prefix == "l/":
            return ["l/../", "/", "", "l//", "elsewhere/2026/", "l/" + "x" * 2000 + "/", "l/2026/"]
        if prefix == "l/2026/":
            return ["l/2026/12/"]
        if prefix == "l/2026/12/":
            return ["l/2026/12/16/", "l/2026/12/99/", "l/2026/12/-1/"]
        return []

    plan = await KeyPlanner().plan("l/", utc(2026, 12, 1), None, children)
    assert plan == ["l/2026/12/16/"]


async def test_failing_children_listing_falls_back_to_root() -> None:
    async def children(prefix: str) -> list[str]:
        raise OSError("denied")

    planner = KeyPlanner()
    assert await planner.plan("l/", utc(2026, 1, 1), None, children) == ["l/"]
    assert planner.warnings


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (
            "AWSLogs/1/CloudTrail/us-east-1/2026/12/16/1_CloudTrail_us-east-1_20261216T0105Z_x.json.gz",
            utc(2026, 12, 16),
        ),
        ("insights/y=2026/m=12/d=16/h=05/m=00/PT1H.json", utc(2026, 12, 16, 5)),
        ("exports/2026-12-16/part.json", utc(2026, 12, 16)),
        ("cloudaudit.googleapis.com/activity/2026/12/16/00:00:00_00:59:59_S0.json", utc(2026, 12, 16)),
        ("plain/file.log", None),
        ("l/2026/13/40/x", None),
    ],
)
def test_key_time_variants(key: str, expected: datetime | None) -> None:
    assert KeyPlanner.key_time(key) == expected


def test_key_in_window() -> None:
    since = utc(2026, 12, 16, 12)
    assert KeyPlanner.key_in_window("l/2026/12/16/x", since, None)  # same day: kept, records filter later
    assert not KeyPlanner.key_in_window("l/2026/12/15/x", since, None)
    assert KeyPlanner.key_in_window("no/date/here", since, None)
    assert not KeyPlanner.key_in_window("l/2026/12/18/x", None, utc(2026, 12, 17))


NOW = utc(2026, 12, 16, 12)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("24h", NOW - timedelta(hours=24)),
        ("7d", NOW - timedelta(days=7)),
        ("30m", NOW - timedelta(minutes=30)),
        ("2w", NOW - timedelta(weeks=2)),
        ("2026-12-01", utc(2026, 12, 1)),
        ("2026-12-01T10:00:00", utc(2026, 12, 1, 10)),
        ("2026-12-01T10:00:00+02:00", utc(2026, 12, 1, 8)),
        (None, None),
    ],
)
def test_parse_window_values(text: str | None, expected: datetime | None) -> None:
    assert KeyPlanner.parse_window(text, NOW) == expected


@pytest.mark.parametrize("text", ["-1h", "0d", "forever", "", "  ", "9999999999d", "1.5h", "24 hours", "2026-13-01"])
def test_parse_window_garbage(text: str) -> None:
    with pytest.raises(ConfigError):
        KeyPlanner.parse_window(text, NOW)


async def test_root_without_trailing_slash_still_plans_by_date() -> None:
    base = "AWSLogs/111122223333/CloudTrail/us-east-1"
    tree = FakeTree([f"{base}/{d}" for d in days(date(2026, 12, 14), 3)])
    plan = await KeyPlanner().plan("AWSLogs", utc(2026, 12, 16), None, tree.children)
    assert plan == [f"{base}/2026/12/16/"]
