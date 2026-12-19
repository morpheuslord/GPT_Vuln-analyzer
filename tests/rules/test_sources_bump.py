"""The weekly pin bump script: new pins, changed licences, hand-moved sources and hostile answers."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from gva.errors import IntelUnavailable
from gva.rules.audit import RulesLog
from gva.rules.sources import SourceFetcher, SourceIndex
from tests.rules.sources_fakes import COMMIT_A, COMMIT_B, FakeGitHub, head_url, make_entry

ROOT = Path(__file__).resolve().parents[2]
LICENCE = b"Example licence text\n"
LICENCE_SHA = hashlib.sha256(LICENCE).hexdigest()


def licence_url(commit: str) -> str:
    return f"https://raw.githubusercontent.com/acme/demo-rules/{commit}/LICENSE"


@pytest.fixture(scope="module")
def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("rules_bump", ROOT / "scripts" / "rules_bump.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["rules_bump"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def github() -> FakeGitHub:
    fake = FakeGitHub()
    fake.add(head_url(), httpx.Response(200, text=COMMIT_B))
    fake.add(licence_url(COMMIT_B), httpx.Response(200, content=LICENCE))
    return fake


@pytest.fixture
def bumper(script: ModuleType, github: FakeGitHub, tmp_path: Path):  # type: ignore[no-untyped-def]
    return script.PinBumper(SourceFetcher(github.client(), RulesLog(tmp_path / "rules.log"), tmp_path))


def list_text(*ids: str) -> str:
    blocks = "".join(
        f'[[sources]]\nid = "{name}"\nname = "{name}"\nref = "{COMMIT_A}"\nbranch = "main"\n\n'
        '[[sources.folders]]\npath = "r"\n\n'
        for name in ids
    )
    return "version = 1\n\n" + blocks


class TestCheck:
    async def test_a_new_head_with_the_same_licence_is_bumped(self, bumper, github: FakeGitHub) -> None:
        entry = make_entry(license_sha256=LICENCE_SHA)
        await bumper.check(entry)
        assert bumper.bumped == [(entry, COMMIT_B)]
        assert "->" in bumper.notes[0]

    async def test_an_unpinned_licence_hash_still_bumps(self, bumper) -> None:
        await bumper.check(make_entry())
        assert len(bumper.bumped) == 1

    async def test_a_changed_licence_is_left_alone_and_named(self, bumper, github: FakeGitHub) -> None:
        github.add(licence_url(COMMIT_B), httpx.Response(200, content=b"new terms"))
        await bumper.check(make_entry(license_sha256=LICENCE_SHA))
        assert bumper.bumped == [] and "NOT bumped" in bumper.notes[0]

    async def test_a_source_already_at_head_is_not_touched(self, bumper, github: FakeGitHub) -> None:
        github.add(head_url(), httpx.Response(200, text=COMMIT_A))
        await bumper.check(make_entry())
        assert bumper.bumped == [] and "already at" in bumper.notes[0]
        assert github.urls == [head_url()]

    async def test_a_hand_moved_source_never_asks_github(self, bumper, github: FakeGitHub) -> None:
        await bumper.check(make_entry(auto_bump=False, note="vendor pins it"))
        assert bumper.bumped == [] and "moved by hand" in bumper.notes[0] and github.requests == []

    @pytest.mark.parametrize("answer", ["", "not a sha", "B" * 40, "g" * 40, "a" * 39, "\x00" * 40, "a" * 4096])
    async def test_a_head_that_is_not_a_commit_is_refused(self, bumper, github: FakeGitHub, answer: str) -> None:
        github.add(head_url(), httpx.Response(200, text=answer))
        if answer == "B" * 40:  # upper case is lowered, so it is a valid sha
            await bumper.check(make_entry())
            assert len(bumper.bumped) == 1
            return
        with pytest.raises(IntelUnavailable):
            await bumper.check(make_entry())
        assert bumper.bumped == []

    async def test_a_missing_licence_file_is_an_error_not_a_bump(self, bumper, github: FakeGitHub) -> None:
        github.add(licence_url(COMMIT_B), httpx.Response(404))
        with pytest.raises(IntelUnavailable):
            await bumper.check(make_entry())
        assert bumper.bumped == []

    async def test_an_http_redirect_for_the_licence_is_refused(self, bumper, github: FakeGitHub) -> None:
        github.add(licence_url(COMMIT_B), httpx.Response(302, headers={"location": "http://evil.example/l"}))
        with pytest.raises(IntelUnavailable):
            await bumper.check(make_entry())
        assert bumper.bumped == []


class TestRewrite:
    async def test_only_the_bumped_pin_changes(self, bumper) -> None:
        await bumper.check(make_entry(id="one"))
        text = list_text("one", "two")
        new = bumper.rewrite(text)
        assert new.count(COMMIT_B) == 1 and new.count(COMMIT_A) == 1
        assert new.index(COMMIT_B) < new.index('id = "two"')

    async def test_a_source_missing_from_the_file_stops_the_run(self, bumper) -> None:
        await bumper.check(make_entry(id="one"))
        with pytest.raises(SystemExit):
            bumper.rewrite(list_text("other"))

    async def test_an_id_that_is_a_prefix_of_another_is_not_confused(self, bumper) -> None:
        await bumper.check(make_entry(id="demo"))
        with pytest.raises(SystemExit):
            bumper.rewrite(list_text("demo-more"))

    def test_nothing_bumped_leaves_the_text_identical(self, bumper) -> None:
        assert bumper.rewrite(list_text("one")) == list_text("one")

    def test_the_real_list_round_trips_through_the_parser(self, script: ModuleType) -> None:
        text = (ROOT / "rules" / "sources.toml").read_text(encoding="utf-8")
        assert SourceIndex.parse(text, "rules/sources.toml").sources


def test_both_source_lists_are_byte_identical() -> None:
    assert (ROOT / "rules" / "sources.toml").read_bytes() == (ROOT / "src/gva/data/rules/sources.toml").read_bytes()
