"""Property tests for the rule layer: the invariants the fuzz harnesses check, run under Hypothesis.

Every test here either returns a documented outcome (a LoadResult, a ConfigError, a RuleSkipped)
or checks a security property: nothing downloads over plain http, nothing leaves its folder,
and a hostile value never breaks out of its SQL literal.
"""

from __future__ import annotations

import contextlib
import importlib.util
import tempfile
from pathlib import Path
from typing import get_args
from urllib.parse import urlparse

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gva.core.evidence import Severity
from gva.errors import ConfigError, IntelUnavailable
from gva.ingest.store import EventStore
from gva.intel.feeds.base import FeedLoader
from gva.rules.audit import RulesLog
from gva.rules.compiler import RuleCompiler
from gva.rules.fields import FieldCatalog
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import LoadResult, LogSource, Provenance, RuleFormat, RuleSkipped, RuleSpec, Stage
from gva.rules.sources import COMMIT_SHA, ArchiveRefused, RuleSourceEntry, SourceFetcher, SourceFolder, SourceIndex

# The hostile inputs and the SQL literal check live in fuzz/hostile.py so the fuzz harnesses and these tests share them.
_spec = importlib.util.spec_from_file_location("gva_fuzz_hostile", Path(__file__).parents[2] / "fuzz" / "hostile.py")
assert _spec is not None and _spec.loader is not None
hostile = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hostile)
HOSTILE_NAMES = hostile.HOSTILE_NAMES
HOSTILE_VALUES = hostile.HOSTILE_VALUES
has_stray_semicolon = hostile.has_stray_semicolon

PROPS = settings(max_examples=200, deadline=None)
REGISTRY = LoaderRegistry()
COMPILER = RuleCompiler(FieldCatalog.load())
PROVENANCE = Provenance(source_id="fuzz", source_name="Fuzz", license="MIT", credit="fuzz", format=RuleFormat.NATIVE)
ENTRY = RuleSourceEntry(
    id="fuzz",
    name="Fuzz",
    repo="https://github.com/owner/repo",
    ref="0" * 40,
    license="MIT",
    license_url="https://opensource.org/license/mit",
    credit="Fuzz",
    homepage="https://example.com",
    enabled_by_default=False,
    folders=[SourceFolder(path="rules", format=RuleFormat.SIGMA)],
)
INDEX_TEMPLATE = """version = 1

[[sources]]
id = "fuzz"
name = "Fuzz"
repo = "{repo}"
ref = "{ref}"
license = "MIT"
license_url = "https://opensource.org/license/mit"
credit = "Fuzz"
homepage = "https://example.com"
enabled_by_default = false

[[sources.folders]]
path = "rules"
format = "sigma"
"""
MODIFIERS = ["", "|contains", "|startswith", "|endswith", "|re", "|all"]
FIELDS = ["src", "path", "ua", "message", "user"]
HTTP_SCHEME_FLAGS = st.lists(st.booleans(), min_size=4, max_size=4)
HTTPS_SCHEME_FLAGS = st.lists(st.booleans(), min_size=5, max_size=5)


def with_casing(scheme: str, flags: list[bool]) -> str:
    """``scheme`` with each letter upper-cased where the matching flag is set."""
    return "".join(char.upper() if flag else char for char, flag in zip(scheme, flags, strict=True))


def rule_spec(detection: dict[str, object], logsource: LogSource | None = None) -> RuleSpec:
    return RuleSpec(
        id="fuzz:rule",
        local_id="rule",
        title="Fuzz",
        level=Severity.MEDIUM,
        logsource=logsource or LogSource(product="gva", category="web"),
        detection=detection,
        provenance=PROVENANCE,
    )


# -- rule loaders ---------------------------------------------------------------------------


@PROPS
@given(text=st.text(max_size=4000), fmt=st.sampled_from(list(RuleFormat)))
def test_loader_never_raises_on_any_text(text: str, fmt: RuleFormat) -> None:
    provenance = PROVENANCE.model_copy(update={"format": fmt})
    result = REGISTRY.for_format(fmt).parse(text, "fuzz.rule", provenance)
    assert isinstance(result, LoadResult)
    assert all(skip.stage in get_args(Stage) for skip in result.skipped)
    assert all(rule.provenance.source_id == "fuzz" for rule in result.rules)


@pytest.mark.parametrize("fmt", list(RuleFormat))
@pytest.mark.parametrize(
    "text",
    ["", "\x00\x00\x00", "﻿", "{" * 5000, "[" * 100_000, "x: [", "a" * 1_000_000],
    ids=["empty", "nul", "bom", "deep-braces", "deep-brackets", "unclosed", "one-long-line"],
)
def test_loader_survives_hostile_text(fmt: RuleFormat, text: str) -> None:
    result = REGISTRY.for_format(fmt).parse(text, "hostile", PROVENANCE.model_copy(update={"format": fmt}))
    assert isinstance(result, LoadResult)


def test_load_file_refuses_oversize_symlink_and_missing_files(tmp_path: Path) -> None:
    loader = REGISTRY.for_format(RuleFormat.SIGMA)
    oversize = tmp_path / "big.yml"
    oversize.write_bytes(b"a" * (loader.MAX_BYTES + 1))
    target = tmp_path / "real.yml"
    target.write_text("title: x\n", encoding="utf-8")
    link = tmp_path / "link.yml"
    link.symlink_to(target)
    for path, reason in ((oversize, "larger"), (link, "symbolic"), (tmp_path / "absent.yml", "cannot read")):
        result = loader.load_file(path, tmp_path, PROVENANCE)
        assert result.rules == []
        assert len(result.skipped) == 1
        assert reason in result.skipped[0].reason


# -- source index and URLs ------------------------------------------------------------------


@PROPS
@given(text=st.text(max_size=3000))
def test_index_parse_returns_index_or_config_error(text: str) -> None:
    try:
        index = SourceIndex.parse(text, "fuzz-sources.toml")
    except ConfigError:
        return
    for entry in index.sources:
        assert urlparse(entry.repo).scheme == "https" and entry.repo.startswith("https://github.com/")
        assert COMMIT_SHA.fullmatch(entry.ref)
        assert all(".." not in folder.path.split("/") and not folder.path.startswith("/") for folder in entry.folders)


def test_index_parses_the_valid_template() -> None:
    index = SourceIndex.parse(INDEX_TEMPLATE.format(repo="https://github.com/owner/repo", ref="0" * 40), "good.toml")
    assert [entry.id for entry in index.sources] == ["fuzz"]


@PROPS
@given(flags=HTTP_SCHEME_FLAGS)
def test_index_rejects_http_repo_casings(flags: list[bool]) -> None:
    scheme = with_casing("http", flags)
    text = INDEX_TEMPLATE.format(repo=f"{scheme}://github.com/owner/repo", ref="0" * 40)
    with pytest.raises(ConfigError):
        SourceIndex.parse(text, "hostile.toml")


@PROPS
@given(flags=HTTP_SCHEME_FLAGS)
def test_http_scheme_variants_refused(flags: list[bool]) -> None:
    url = f"{with_casing('http', flags)}://example.com/index.json"
    with pytest.raises(IntelUnavailable):
        FeedLoader.check_url(url, "fuzz")


@PROPS
@given(flags=HTTPS_SCHEME_FLAGS)
def test_https_scheme_variants_accepted(flags: list[bool]) -> None:
    FeedLoader.check_url(f"{with_casing('https', flags)}://example.com/index.json", "fuzz")


# -- archive extraction ---------------------------------------------------------------------


def fetcher_in(root: Path) -> SourceFetcher:
    return SourceFetcher(httpx.AsyncClient(), RulesLog(root / "rules.log"), root / "rules")


def extract_hostile(root: Path, archive: bytes) -> None:
    """Extract into ``root/dest``; a refusal is the documented outcome, anything written outside is not."""
    dest = root / "dest"
    with contextlib.suppress(ArchiveRefused):
        fetcher_in(root).extract(archive, ENTRY, dest)
    assert not (root / "escape.yml").exists()
    assert not (root / "skipped.yml").exists()
    if dest.exists():
        for written in dest.rglob("*"):
            assert written.resolve().is_relative_to(dest.resolve())


MEMBER = st.tuples(
    st.one_of(st.sampled_from(HOSTILE_NAMES), st.text(max_size=120)).map(lambda name: name.replace("\x00", "") or "x"),
    st.sampled_from(hostile.KINDS),
    st.binary(max_size=200),
)


@PROPS
@given(members=st.lists(MEMBER, max_size=8), prefixed=st.booleans())
def test_extract_never_writes_outside_destination(members: list[tuple[str, str, bytes]], prefixed: bool) -> None:
    if prefixed:
        members = [(f"{hostile.PREFIX}/{name}", kind, body) for name, kind, body in members]
    with tempfile.TemporaryDirectory() as tmp:
        extract_hostile(Path(tmp), hostile.tar_gz(members))


@pytest.mark.parametrize("name", HOSTILE_NAMES)
@pytest.mark.parametrize("kind", hostile.KINDS)
def test_extract_handles_each_hostile_name_and_member_kind(tmp_path: Path, name: str, kind: str) -> None:
    extract_hostile(tmp_path, hostile.tar_gz([(f"{hostile.PREFIX}/{name}", kind, b"title: fuzz\n")]))


@pytest.mark.parametrize("name", ["rules/\x9b2J.yml", "rules/\x7f.yml", "rules/a\\b.yml"])
def test_extract_refuses_odd_characters_in_a_kept_folder(tmp_path: Path, name: str) -> None:
    archive = hostile.tar_gz([(f"{hostile.PREFIX}/{name}", "file", b"title: x\n")])
    with pytest.raises(ArchiveRefused, match="unsafe path"):
        fetcher_in(tmp_path).extract(archive, ENTRY, tmp_path / "dest")


def test_extract_refuses_links_devices_and_a_lying_size(tmp_path: Path) -> None:
    for kind in ("symlink", "hardlink", "chardev", "fifo"):
        with pytest.raises(ArchiveRefused):
            fetcher_in(tmp_path).extract(
                hostile.tar_gz([(f"{hostile.PREFIX}/rules/x.yml", kind, b"")]), ENTRY, tmp_path / kind
            )
    lying = hostile.tar_gz([(f"{hostile.PREFIX}/rules/x.yml", "file", b"short")], declared_size=1 << 40)
    with pytest.raises(ArchiveRefused):
        fetcher_in(tmp_path).extract(lying, ENTRY, tmp_path / "lying")


@PROPS
@given(junk=st.binary(max_size=2000))
def test_extract_survives_random_bytes(junk: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        extract_hostile(Path(tmp), junk)


# -- rule compiler --------------------------------------------------------------------------


@PROPS
@given(
    field=st.sampled_from(FIELDS),
    modifier=st.sampled_from(MODIFIERS),
    value=st.one_of(st.sampled_from(HOSTILE_VALUES), st.text(max_size=5000)),
)
def test_compiled_values_stay_inside_their_literals(field: str, modifier: str, value: str) -> None:
    spec = rule_spec({"selection": {field + modifier: value}, "condition": "selection"})
    try:
        compiled = COMPILER.compile(spec)
    except RuleSkipped:
        return
    assert not has_stray_semicolon(compiled.sql)


@pytest.fixture(scope="module")
def reader(tmp_path_factory: pytest.TempPathFactory) -> EventStore:
    path = tmp_path_factory.mktemp("store") / "events.duckdb"
    EventStore(path).close()
    store = EventStore(path, read_only=True)
    COMPILER.prepare(store)
    yield store
    store.close()


@PROPS
@given(value=st.one_of(st.sampled_from(HOSTILE_VALUES), st.text(max_size=300)))
def test_compiled_sql_binds_on_an_empty_events_table(reader: EventStore, value: str) -> None:
    spec = rule_spec({"selection": {"path|contains": value}, "condition": "selection"})
    try:
        compiled = COMPILER.compile(spec)
    except RuleSkipped:
        return
    reader._conn.execute("EXPLAIN " + compiled.sql)


@pytest.mark.parametrize("category", ["network", "web", "auth", "dns", "app"])
@pytest.mark.parametrize("field", FIELDS)
def test_a_field_missing_from_the_log_source_is_skipped_not_unbound(
    reader: EventStore, category: str, field: str
) -> None:
    # Found by fuzzing: "query" is a DNS column, so on any other log source the SQL did not bind.
    spec = rule_spec(
        {"selection": {field + "|contains": "x"}, "condition": "selection"}, LogSource(product="gva", category=category)
    )
    try:
        compiled = COMPILER.compile(spec)
    except RuleSkipped:
        return
    reader._conn.execute("EXPLAIN " + compiled.sql)


@pytest.mark.parametrize("modifier", ["", "|contains", "|startswith", "|endswith", "|re"])
def test_a_text_match_on_a_numeric_column_binds(reader: EventStore, modifier: str) -> None:
    # Found by fuzzing: ilike_escape() has no INTEGER overload, so a port matched as text did not bind.
    spec = rule_spec(
        {"selection": {"dport" + modifier: "44"}, "condition": "selection"},
        LogSource(product="gva", category="network"),
    )
    reader._conn.execute("EXPLAIN " + COMPILER.compile(spec).sql)


def test_unmapped_field_is_skipped_not_compiled() -> None:
    spec = rule_spec({"selection": {"no_such_field_at_all": "x"}, "condition": "selection"})
    with pytest.raises(RuleSkipped):
        COMPILER.compile(spec)


def test_hostile_empty_and_absurd_detections_are_skipped_or_compiled() -> None:
    for detection in ({"selection": {}, "condition": "selection"}, {"condition": ""}):
        with contextlib.suppress(RuleSkipped):
            COMPILER.compile(rule_spec(detection))
