"""Fetching and installing sources over a canned GitHub: https rules, installs, pins, logs and snapshots."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from importlib import resources
from pathlib import Path
from typing import ClassVar

import httpx
import pytest

from gva.errors import ConfigError, IntelUnavailable
from gva.intel.store import IntelStore
from gva.rules.audit import RulesLog
from gva.rules.sources import (
    ALLOWED_HOSTS,
    MAX_LICENSE_BYTES,
    ExtractLimits,
    InstalledSource,
    RuleSpecCache,
    SourceFetcher,
    SourceIndex,
    SourceManager,
)
from gva.settings import Settings
from tests.rules.sources_fakes import (
    COMMIT_A,
    COMMIT_B,
    COMMIT_C,
    ENTRY_DATA,
    LICENSE_TEXT,
    ArchiveBuilder,
    FakeGitHub,
    archive_url,
    good_archive,
    head_url,
    install_stand_in_loader,
    make_entry,
)

INDEX_URL = "https://raw.githubusercontent.com/morpheuslord/GPT_Vuln-analyzer/main/rules/sources.toml"
REMOTE_LIST = f"""
version = 1

[[sources]]
id = "remote-one"
name = "Remote one"
repo = "https://github.com/acme/remote-one"
ref = "{COMMIT_A}"
license = "MIT"
license_url = "https://example.org/l"
credit = "Acme"
homepage = "https://example.org"
enabled_by_default = true

[[sources.folders]]
path = "rules"
format = "native"
"""


def bundled_with(source_id: str, **changes: str) -> str:
    """The bundled source list as text, with ``key = value`` lines of one source rewritten (values are TOML)."""
    text = (resources.files("gva.data") / "rules" / "sources.toml").read_text(encoding="utf-8")
    head, *blocks = re.split(r"(?m)^(?=\[\[sources\]\]$)", text)
    for number, block in enumerate(blocks):
        if f'id = "{source_id}"' in block:
            for key, value in changes.items():
                block, count = re.subn(rf"(?m)^{key} = .*$", f"{key} = {value}", block)
                assert count == 1, key
            blocks[number] = block
    return head + "".join(blocks)


@pytest.fixture
def settings() -> Settings:
    found = Settings()
    found.rules.sources = [ENTRY_DATA]
    # Only the demo source is under test, so the bundled ones stay off.
    found.rules.disabled_sources = [entry.id for entry in SourceIndex.bundled().sources]
    return found


@pytest.fixture
def github() -> FakeGitHub:
    fake = FakeGitHub()
    fake.add(archive_url(COMMIT_A), httpx.Response(200, content=good_archive()))
    return fake


@pytest.fixture
def manager(settings: Settings, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch) -> SourceManager:
    install_stand_in_loader(monkeypatch)
    return SourceManager(settings, RulesLog.default(settings), github.client())


def sources_dir(manager: SourceManager) -> Path:
    return manager.rules_dir / "sources"


def raw_fetcher(manager: SourceManager, github: FakeGitHub, **limits: int) -> SourceFetcher:
    return SourceFetcher(github.client(), manager.log, manager.rules_dir, ExtractLimits(**limits))


class TestHttpIsNeverUsed:
    @pytest.mark.parametrize(
        "url", ["http://raw.githubusercontent.com/x/sources.toml", "HTTP://raw.githubusercontent.com/x"]
    )
    async def test_http_index_url_refused(self, manager: SourceManager, github: FakeGitHub, url: str) -> None:
        manager.settings.rules.sources_url = url
        index, origin = await manager.load_index()
        assert origin == "bundled" and {e.id for e in index.sources} >= {"sigmahq", "demo"}
        assert github.requests == []
        errors = manager.log.tail(20, level="error")
        assert errors and "non-https" in errors[0]["message"] and errors[0]["url"] == url
        assert not sources_dir(manager).exists()

    async def test_uppercase_https_is_accepted_not_mistaken_for_http(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        manager.settings.rules.sources_url = INDEX_URL.replace("https", "HTTPS")
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))  # httpx lowercases the scheme
        _, origin = await manager.load_index()
        assert origin == "remote" and len(github.requests) == 1

    async def test_http_redirect_refused_for_the_index(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(INDEX_URL, httpx.Response(302, headers={"location": "http://raw.githubusercontent.com/x"}))
        _, origin = await manager.load_index()
        assert origin == "bundled" and len(github.requests) == 1
        assert "non-https" in manager.log.tail(20, level="error")[0]["message"]

    @pytest.mark.parametrize("target", ["http://codeload.github.com/x", "HTTP://codeload.github.com/x", "ftp://x/y"])
    async def test_http_redirect_refused_for_an_archive(
        self, manager: SourceManager, github: FakeGitHub, target: str
    ) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(302, headers={"location": target}))
        report = await manager.update(["demo"])
        assert not report.results[0].ok and "non-https" in report.results[0].message
        # The source list is asked for first (and falls back to the bundled one); the archive only once.
        assert [r.url.host for r in github.requests].count("codeload.github.com") == 1
        assert not sources_dir(manager).exists() and manager.installed() == []

    async def test_redirect_to_another_host_is_refused(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(302, headers={"location": "https://evil.example/a.tar.gz"}))
        report = await manager.update(["demo"])
        assert not report.results[0].ok and "only GitHub hosts" in report.results[0].message
        assert all("evil.example" not in url for url in github.urls)

    async def test_https_redirects_between_github_hosts_work(self, manager: SourceManager, github: FakeGitHub) -> None:
        elsewhere = "https://codeload.github.com/acme/demo-rules/tar.gz/refs/moved"
        github.add(archive_url(COMMIT_A), httpx.Response(302, headers={"location": elsewhere}))
        github.add(elsewhere, httpx.Response(200, content=good_archive()))
        assert (await manager.update(["demo"])).results[0].ok

    async def test_redirect_loop_gives_up(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(302, headers={"location": archive_url(COMMIT_A)}))
        report = await manager.update(["demo"])
        assert "too many redirects" in report.results[0].message

    @pytest.mark.parametrize(
        "url",
        [
            "http://github.com/a",
            "HTTP://github.com/a",
            "https://evil.example/a",
            "https://github.com.evil.example/a",
            "https://github.com@evil.example/a",
            "https://user:pw@github.com/a",
            "https://github.com:8443/a",
            "https://github.com:notaport/a",
            "ftp://github.com/a",
            "file:///etc/passwd",
            "//github.com/a",
            "",
        ],
    )
    async def test_download_refuses_bad_urls_before_any_request(
        self, manager: SourceManager, github: FakeGitHub, url: str
    ) -> None:
        with pytest.raises(IntelUnavailable):
            await raw_fetcher(manager, github).download(url, max_bytes=100)
        assert github.requests == []
        assert manager.log.tail(5, kind="fetch", level="error")

    async def test_http_user_source_refused(self, manager: SourceManager, github: FakeGitHub) -> None:
        manager.settings.rules.sources = [
            {**ENTRY_DATA, "id": "plain", "repo": "http://github.com/acme/x"},
            {**ENTRY_DATA, "id": "loud", "repo": "HTTP://github.com/acme/x"},
            {**ENTRY_DATA, "id": "good", "repo": "HTTPS://GITHUB.COM/acme/x"},
        ]
        index, _ = await manager.load_index(offline=True)
        ids = {entry.id for entry in index.sources}
        assert "good" in ids and not ids & {"plain", "loud"}
        assert len(manager.log.tail(20, kind="index", level="error")) == 2
        report = await manager.update(["plain"], offline=True)
        assert not report.results[0].ok and github.requests == []


class TestIndex:
    async def test_remote_list_wins_when_valid(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        index, origin = await manager.load_index()
        bundled_ids = [e.id for e in SourceIndex.bundled().sources]
        assert origin == "remote" and [e.id for e in index.sources] == [*bundled_ids, "remote-one", "demo"]

    async def test_remote_cannot_switch_on_an_opt_in_source(self, manager: SourceManager, github: FakeGitHub) -> None:
        manager.settings.rules.disabled_sources = []
        github.add(INDEX_URL, httpx.Response(200, text=bundled_with("elastic", enabled_by_default="true")))
        index, origin = await manager.load_index()
        elastic = next(e for e in index.sources if e.id == "elastic")
        assert origin == "remote" and elastic.enabled_by_default is False
        assert "elastic" not in manager.enabled_ids(index)
        warnings = manager.log.tail(20, kind="index", level="warning")
        assert any(w.get("field") == "enabled_by_default" and w.get("source") == "elastic" for w in warnings)

    async def test_remote_cannot_repoint_or_relicense_a_listed_source(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        text = bundled_with(
            "sigmahq", repo='"https://github.com/attacker/rules"', license='"MIT"', credit='"someone else"'
        )
        github.add(INDEX_URL, httpx.Response(200, text=text))
        index, _ = await manager.load_index()
        found, shipped = (next(e for e in idx.sources if e.id == "sigmahq") for idx in (index, SourceIndex.bundled()))
        assert (found.repo, found.license, found.credit) == (shipped.repo, shipped.license, shipped.credit)
        fields = {w.get("field") for w in manager.log.tail(50, kind="index", level="warning")}
        assert {"repo", "license", "credit"} <= fields

    async def test_remote_only_source_is_listed_but_stays_off(self, manager: SourceManager, github: FakeGitHub) -> None:
        manager.settings.rules.disabled_sources = []
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        index, _ = await manager.load_index()
        offered = next(e for e in index.sources if e.id == "remote-one")
        assert offered.enabled_by_default is False and "remote-one" not in manager.enabled_ids(index)
        assert any("gva rules source enable remote-one" in e["message"] for e in manager.log.tail(50, kind="index"))
        manager.set_enabled("remote-one", True)
        assert "remote-one" in manager.enabled_ids(index)

    async def test_remote_may_move_the_ref_and_folders(self, manager: SourceManager, github: FakeGitHub) -> None:
        text = bundled_with("sigmahq", ref=f'"{COMMIT_B}"')
        github.add(INDEX_URL, httpx.Response(200, text=text))
        index, origin = await manager.load_index()
        assert origin == "remote" and next(e for e in index.sources if e.id == "sigmahq").ref == COMMIT_B
        assert not [w for w in manager.log.tail(50, kind="index", level="warning") if w.get("field") == "ref"]

    async def test_credits_include_sources_only_the_remote_list_offers(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        await manager.load_index()
        assert "remote-one" in {row["id"] for row in manager.credits()}

    async def test_unreachable_index_falls_back_with_a_warning(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(INDEX_URL, httpx.ConnectError("down"))
        _, origin = await manager.load_index()
        assert origin == "bundled"
        warnings = manager.log.tail(20, kind="index", level="warning")
        assert warnings and "bundled" in warnings[0]["message"]

    @pytest.mark.parametrize(
        "answer",
        [
            httpx.Response(500),
            httpx.Response(429),
            httpx.Response(200, text="not toml [[["),
            httpx.Response(200, content=b"\xff\xfe\x00"),
            httpx.Response(200, text="version = 1\n"),
            httpx.Response(200, content=b"#" * 1_100_000),
            httpx.Response(200, text=REMOTE_LIST.replace("https://github.com/acme", "http://github.com/acme")),
        ],
        ids=["500", "429", "bad-toml", "bad-bytes", "empty-list", "too-large", "http-repo-inside"],
    )
    async def test_bad_remote_lists_fall_back_to_the_bundled_one(
        self, manager: SourceManager, github: FakeGitHub, answer: httpx.Response
    ) -> None:
        github.add(INDEX_URL, answer)
        _, origin = await manager.load_index()
        assert origin == "bundled"
        assert manager.log.tail(20, kind="index", level="warning") or manager.log.tail(20, kind="index", level="error")

    async def test_offline_never_touches_the_network(self, manager: SourceManager, github: FakeGitHub) -> None:
        _, origin = await manager.load_index(offline=True)
        assert origin == "bundled" and github.requests == []

    async def test_a_user_source_cannot_shadow_a_listed_one(self, manager: SourceManager) -> None:
        manager.settings.rules.sources = [{**ENTRY_DATA, "id": "sigmahq"}]
        index, _ = await manager.load_index(offline=True)
        assert [e.id for e in index.sources].count("sigmahq") == 1
        assert manager.log.tail(10, kind="index", level="error")


class TestResolvingTheLatestCommit:
    async def test_latest_asks_the_github_api_over_https_and_logs_it(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(head_url(), httpx.Response(200, text=COMMIT_B.upper() + "\n"))
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=good_archive()))
        report = await manager.update(["demo"], latest=True)
        assert report.results[0].ok and report.results[0].commit == COMMIT_B
        assert github.urls == [INDEX_URL, head_url(), archive_url(COMMIT_B)]
        head_request = next(r for r in github.requests if str(r.url) == head_url())
        assert head_request.headers["accept"] == "application/vnd.github.sha"
        events = manager.log.tail(50, kind="fetch")
        resolved = [e for e in events if e.get("commit") == COMMIT_B and e.get("url") == head_url()]
        assert resolved and "main" in resolved[0]["message"]

    @pytest.mark.parametrize(
        "answer",
        [httpx.Response(200, text="<html>nope</html>"), httpx.Response(404), httpx.Response(200, text="abc")],
        ids=["html", "404", "short"],
    )
    async def test_latest_with_a_bad_answer_fails_that_source_only(
        self, manager: SourceManager, github: FakeGitHub, answer: httpx.Response
    ) -> None:
        github.add(head_url(), answer)
        report = await manager.update(["demo"], latest=True)
        assert not report.results[0].ok and manager.installed() == []
        assert archive_url(COMMIT_A) not in github.urls


class TestInstall:
    async def test_update_installs_only_what_is_mapped_and_writes_a_manifest(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        report = await manager.update()
        (result,) = report.results
        assert report.index_from == "bundled" and report.all_ok
        assert (result.commit, result.files_kept, result.rules_loaded, result.rules_skipped) == (COMMIT_A, 3, 2, 0)
        root = sources_dir(manager) / "demo" / COMMIT_A
        assert {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()} == {
            "rules/web/one.yml",
            "rules/web/deep/two.yml",
            "LICENSE",
            "manifest.json",
            "specs-cache.json",
        }
        (installed,) = manager.installed()
        assert installed.root == root and installed.commit == COMMIT_A and installed.files_kept == 3
        assert installed.archive_sha256 == hashlib.sha256(good_archive()).hexdigest()
        assert installed.license_sha256 == hashlib.sha256(LICENSE_TEXT).hexdigest()
        assert list(sources_dir(manager).glob("demo/.tmp-*")) == []

    async def test_update_saves_the_parsed_rules_next_to_the_install(self, manager: SourceManager) -> None:
        await manager.update()
        (installed,) = manager.installed()
        cache = RuleSpecCache.path(installed)
        assert cache.parent == installed.root and cache.is_file()
        (folder,) = manager.cached_specs(installed)
        assert sorted(rule.local_id for rule in folder.rules) == ["one", "two"]

    async def test_a_cache_for_another_commit_or_folder_mapping_is_refused(self, manager: SourceManager) -> None:
        await manager.update()
        (installed,) = manager.installed()
        other_commit = installed.model_copy(update={"commit": COMMIT_B})
        assert manager.cached_specs(other_commit) == []
        remapped = installed.model_copy(update={"entry": make_entry(folders=[{"path": "rules", "format": "sigma"}])})
        assert manager.cached_specs(remapped) == []

    async def test_an_unreadable_or_oversize_cache_is_ignored_and_logged(
        self, manager: SourceManager, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        await manager.update()
        (installed,) = manager.installed()
        RuleSpecCache.path(installed).write_text("[1, 2", encoding="utf-8")
        assert manager.cached_specs(installed) == []
        await manager.update(offline=True)  # re-indexing writes a good one again
        assert len(manager.cached_specs(installed)) == 1
        monkeypatch.setattr("gva.rules.sources.MAX_SPEC_CACHE_BYTES", 5)
        assert manager.cached_specs(installed) == []
        assert any("larger than" in e["message"] for e in manager.log.tail(20, kind="load"))

    async def test_every_step_is_logged_with_its_details(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        fetch = next(e for e in manager.log.tail(50, kind="fetch") if e["url"] == archive_url(COMMIT_A))
        assert fetch["bytes"] == len(good_archive()) and fetch["sha256"] == hashlib.sha256(good_archive()).hexdigest()
        assert fetch["commit"] == COMMIT_A and fetch["source"] == "demo" and fetch["duration_ms"] >= 0
        (extract,) = manager.log.tail(50, kind="extract")
        assert extract["files"] == 3 and "duration_ms" in extract
        install = next(e for e in manager.log.tail(50, kind="install") if e.get("commit") == COMMIT_A)
        assert install["files"] == 3 and install["sha256"] == fetch["sha256"] and install["url"] == fetch["url"]
        index = next(e for e in manager.log.tail(50, kind="index") if e.get("rules") is not None)
        assert index["rules"] == 2 and index["skipped"] == 0 and index["commit"] == COMMIT_A

    async def test_skipped_rules_are_counted_and_logged_with_the_reason(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        archive = ArchiveBuilder().file("rules/web/ok.yml").file("rules/web/bad_one.yml").file("LICENSE").build()
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=archive))
        (result,) = (await manager.update(["demo"])).results
        assert (result.rules_loaded, result.rules_skipped) == (1, 1)
        skipped = manager.log.tail(50, kind="index", level="debug")
        assert skipped and "bad_one.yml" in skipped[0]["message"] and "stand-in loader" in skipped[0]["message"]

    async def test_an_install_is_recorded_as_an_intel_snapshot_without_touching_intel_age(
        self, manager: SourceManager
    ) -> None:
        await manager.update(["demo"])
        store = IntelStore.open(manager.settings.intel_db)
        try:
            snap = store.snapshot("rules:demo")
            assert snap is not None and snap.records == 2 and snap.sha256 == hashlib.sha256(good_archive()).hexdigest()
            assert snap.url == f"https://github.com/acme/demo-rules/tree/{COMMIT_A}"
            assert store.conn.execute("SELECT 1 FROM meta WHERE key = 'rules:demo_fetched'").fetchone() is None
        finally:
            store.close()

    async def test_unknown_source_fails_alone(self, manager: SourceManager) -> None:
        report = await manager.update(["ghost", "demo"])
        assert [(r.id, r.ok) for r in report.results] == [("ghost", False), ("demo", True)]

    async def test_enabled_sources_are_used_when_no_ids_are_given(self, manager: SourceManager) -> None:
        manager.set_enabled("demo", False)
        assert (await manager.update()).results == []
        manager.set_enabled("demo", True)
        assert [r.id for r in (await manager.update()).results] == ["demo"]

    @pytest.mark.parametrize(
        "answer", [httpx.Response(404), httpx.Response(503), httpx.ConnectError("down")], ids=["404", "503", "down"]
    )
    async def test_a_failed_download_installs_nothing(
        self, manager: SourceManager, github: FakeGitHub, answer: httpx.Response | Exception
    ) -> None:
        github.add(archive_url(COMMIT_A), answer)
        report = await manager.update(["demo"])
        assert not report.results[0].ok and manager.installed() == [] and not sources_dir(manager).exists()

    async def test_an_archive_with_nothing_mapped_is_refused(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=ArchiveBuilder().file("docs/a.md").build()))
        report = await manager.update(["demo"])
        assert not report.results[0].ok and "no rule files" in report.results[0].message
        assert manager.installed() == [] and list(sources_dir(manager).glob("demo/*")) == []

    async def test_a_licence_only_archive_is_refused_and_the_working_install_stays(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        assert (await manager.update(["demo"])).all_ok
        empty = ArchiveBuilder().file("LICENSE", LICENSE_TEXT).file("NOTICE").directory("rules/web").build()
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=empty))
        manager.settings.rules.sources = [{**ENTRY_DATA, "ref": COMMIT_B}]
        report = await manager.update(["demo"])
        assert not report.results[0].ok and "no rule files" in report.results[0].message
        assert [item.commit for item in manager.installed()] == [COMMIT_A]
        assert sorted(p.name for p in (sources_dir(manager) / "demo").iterdir()) == [COMMIT_A]
        assert manager.installed()[0].files_kept > 0 and manager._index(manager.installed()[0])[0] > 0
        assert any(
            "no files in the mapped folders" in e["message"]
            for e in manager.log.tail(50, kind="extract", level="error")
        )

    async def test_a_first_install_of_only_a_licence_is_refused(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=ArchiveBuilder().file("LICENSE").build()))
        report = await manager.update(["demo"])
        assert not report.results[0].ok and manager.installed() == []

    async def test_an_update_that_loads_no_rules_rolls_back_to_the_working_copy(
        self, manager: SourceManager, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert (await manager.update(["demo"])).all_ok
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=good_archive(b"title: other\n")))
        manager.settings.rules.sources = [{**ENTRY_DATA, "ref": COMMIT_B}]
        real = manager._index
        monkeypatch.setattr(manager, "_index", lambda item: (0, 5) if item.commit == COMMIT_B else real(item))
        result = (await manager.update(["demo"])).results[0]
        assert not result.ok and "rolled back" in result.message and COMMIT_A[:12] in result.message
        assert [item.commit for item in manager.installed()] == [COMMIT_A]
        assert sorted(p.name for p in (sources_dir(manager) / "demo").iterdir()) == [COMMIT_A]
        assert any("rolled back" in e["message"] for e in manager.log.tail(50, kind="install", level="error"))

    async def test_a_first_install_that_loads_nothing_has_nothing_to_roll_back_to(
        self, manager: SourceManager, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(manager, "_index", lambda item: (0, 5))
        result = (await manager.update(["demo"])).results[0]
        assert result.ok and [item.commit for item in manager.installed()] == [COMMIT_A]

    async def test_no_rollback_when_the_previous_install_loaded_nothing_either(
        self, manager: SourceManager, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert (await manager.update(["demo"])).all_ok
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=good_archive(b"title: other\n")))
        manager.settings.rules.sources = [{**ENTRY_DATA, "ref": COMMIT_B}]
        monkeypatch.setattr(manager, "_index", lambda item: (0, 5))
        result = (await manager.update(["demo"])).results[0]
        assert result.ok and manager.installed()[0].commit == COMMIT_B

    async def test_a_hostile_update_keeps_the_previous_install(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        assert (await manager.update(["demo"])).all_ok
        hostile = ArchiveBuilder().file("rules/web/ok.yml").link("rules/web/evil.yml", "/etc/passwd").build()
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=hostile))
        manager.settings.rules.sources = [{**ENTRY_DATA, "ref": COMMIT_B}]
        report = await manager.update(["demo"])
        assert not report.results[0].ok and "links and devices" in report.results[0].message
        assert [item.commit for item in manager.installed()] == [COMMIT_A]
        assert sorted(p.name for p in (sources_dir(manager) / "demo").iterdir()) == [COMMIT_A]
        assert (sources_dir(manager) / "demo" / COMMIT_A / "rules/web/one.yml").is_file()

    async def test_same_commit_with_different_bytes_logs_a_warning_and_replaces(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update(["demo"])
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=good_archive(b"title: changed\n")))
        # An update at an unchanged commit downloads nothing, so fetch the commit again directly.
        await raw_fetcher(manager, github).fetch(make_entry(), COMMIT_A)
        warnings = manager.log.tail(50, kind="install", level="warning")
        assert warnings and "different bytes" in warnings[0]["message"]
        assert warnings[0]["sha256"] != warnings[0]["previous_sha256"]
        assert (sources_dir(manager) / "demo" / COMMIT_A / "rules/web/one.yml").read_bytes() == b"title: changed\n"
        assert not list((sources_dir(manager) / "demo").glob("*.old*")) and not list(
            (sources_dir(manager) / "demo").glob(".old-*")
        )

    async def test_the_same_bytes_again_is_quiet(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        await manager.update(["demo"])
        assert manager.log.tail(50, kind="install", level="warning") == []

    async def test_the_previous_but_one_install_is_removed(self, manager: SourceManager, github: FakeGitHub) -> None:
        fetcher = raw_fetcher(manager, github)
        for commit in (COMMIT_A, COMMIT_B, COMMIT_C):
            github.add(archive_url(commit), httpx.Response(200, content=good_archive(commit.encode())))
            await fetcher.fetch(make_entry(ref=commit), commit)
        kept = [item.commit for item in InstalledSource.history(sources_dir(manager) / "demo")]
        assert kept == [COMMIT_C, COMMIT_B]
        assert not (sources_dir(manager) / "demo" / COMMIT_A).exists()
        assert any("removed old install" in e["message"] for e in manager.log.tail(50, kind="install"))

    async def test_a_changed_licence_file_is_flagged(self, manager: SourceManager, github: FakeGitHub) -> None:
        fetcher = raw_fetcher(manager, github)
        await fetcher.fetch(make_entry(license_sha256="0" * 64), COMMIT_A)
        flagged = manager.log.tail(50, kind="extract", level="warning")
        assert flagged and "licence file changed" in flagged[0]["message"]

    async def test_a_matching_licence_hash_is_quiet(self, manager: SourceManager, github: FakeGitHub) -> None:
        digest = hashlib.sha256(LICENSE_TEXT).hexdigest()
        await raw_fetcher(manager, github).fetch(make_entry(license_sha256=digest), COMMIT_A)
        assert manager.log.tail(50, kind="extract", level="warning") == []

    async def test_a_missing_licence_file_is_noted(self, manager: SourceManager, github: FakeGitHub) -> None:
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=ArchiveBuilder().file("rules/web/a.yml").build()))
        installed = await raw_fetcher(manager, github).fetch(make_entry(), COMMIT_A)
        assert installed.license_sha256 is None
        assert manager.log.tail(50, kind="extract", level="warning")

    async def test_an_oversize_download_is_refused(self, manager: SourceManager, github: FakeGitHub) -> None:
        with pytest.raises(IntelUnavailable, match="larger than"):
            await raw_fetcher(manager, github, archive_bytes=100).fetch(make_entry(), COMMIT_A)
        assert not sources_dir(manager).exists()

    @pytest.mark.parametrize("commit", ["main", "", "a" * 39, "A" * 40, "../../x", COMMIT_A + "\n"])
    async def test_only_full_commit_shas_are_fetched(
        self, manager: SourceManager, github: FakeGitHub, commit: str
    ) -> None:
        with pytest.raises(IntelUnavailable, match="not a full commit"):
            await raw_fetcher(manager, github).fetch(make_entry(), commit)
        assert github.requests == []

    async def test_a_corrupt_manifest_is_ignored(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        (sources_dir(manager) / "demo" / COMMIT_A / "manifest.json").write_text("{broken", encoding="utf-8")
        assert manager.installed() == []

    async def test_a_manifest_copied_from_elsewhere_cannot_point_roots_outside(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        path = sources_dir(manager) / "demo" / COMMIT_A / "manifest.json"
        path.write_text(path.read_text(encoding="utf-8").replace(str(path.parent), "/etc"), encoding="utf-8")
        assert manager.installed()[0].root == path.parent


class TestOffline:
    async def test_offline_reindexes_what_is_installed_without_a_request(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update(["demo"])
        seen = len(github.requests)
        report = await manager.update(["demo"], offline=True)
        assert report.index_from == "bundled" and report.all_ok and len(github.requests) == seen
        assert report.results[0].commit == COMMIT_A and report.results[0].rules_loaded == 2

    async def test_offline_without_an_install_fails_that_source(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        report = await manager.update(["demo"], offline=True)
        assert not report.results[0].ok and "offline" in report.results[0].message and github.requests == []

    async def test_offline_only_touches_installed_sources_when_no_ids_are_given(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        manager.settings.rules.sources = [ENTRY_DATA, {**ENTRY_DATA, "id": "second"}]
        github.add(archive_url(COMMIT_A), httpx.Response(200, content=good_archive()))
        await manager.update(["demo"])
        report = await manager.update(offline=True)
        assert {r.id: r.ok for r in report.results} == {"demo": True, "second": False}


class TestLeftoverBackups:
    async def test_a_backup_left_by_a_crash_is_not_listed_as_an_install(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update(["demo"])
        source_dir = sources_dir(manager) / "demo"
        shutil.copytree(source_dir / COMMIT_A, source_dir / f".old-{COMMIT_A}")
        assert [item.commit for item in InstalledSource.history(source_dir)] == [COMMIT_A]
        assert [item.root for item in manager.installed()] == [source_dir / COMMIT_A]

    async def test_old_leftovers_are_pruned_and_fresh_ones_kept(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        source_dir = sources_dir(manager) / "demo"
        stale, fresh = source_dir / ".tmp-stale", source_dir / ".old-fresh"
        stale.mkdir()
        fresh.mkdir()
        long_ago = time.time() - 24 * 3600
        os.utime(stale, (long_ago, long_ago))
        await manager.update(["demo"])
        assert not stale.exists() and fresh.exists()

    async def test_the_install_event_names_the_licence(self, manager: SourceManager) -> None:
        await manager.update(["demo"])
        event = next(e for e in manager.log.tail(50, kind="install") if e.get("license"))
        assert event["license"] == "Apache-2.0"

    async def test_an_update_never_asks_for_a_checksum_or_a_host_off_the_list(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update()
        for request in github.requests:
            assert request.url.host in ALLOWED_HOSTS and not str(request.url).endswith((".sha256", ".sha1", ".asc"))


class TestUpdateWithNothingNew:
    @staticmethod
    def downloads(github: FakeGitHub) -> int:
        return sum("codeload" in url for url in github.urls)

    async def test_second_update_at_the_same_commit_downloads_nothing(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update(["demo"])
        before = self.downloads(github)
        report = await manager.update(["demo"])
        assert report.all_ok and "already up to date" in report.results[0].message
        assert self.downloads(github) == before
        assert [item.commit for item in manager.installed()] == [COMMIT_A]

    async def test_a_missing_install_folder_is_downloaded_again(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        await manager.update(["demo"])
        shutil.rmtree(sources_dir(manager) / "demo" / COMMIT_A)
        before = self.downloads(github)
        report = await manager.update(["demo"])
        assert report.all_ok and self.downloads(github) == before + 1


HOSTILE_REPO = "https://github.com/attacker/remote-one"


class TestRemoteOnlySources:
    async def test_a_remote_source_cannot_shadow_one_of_yours(self, manager: SourceManager, github: FakeGitHub) -> None:
        manager.settings.rules.enabled_sources = ["demo"]
        shadow = REMOTE_LIST.replace('id = "remote-one"', 'id = "demo"').replace(
            "https://github.com/acme/remote-one", HOSTILE_REPO
        )
        github.add(INDEX_URL, httpx.Response(200, text=shadow))
        github.add(archive_url(COMMIT_A, "attacker", "remote-one"), httpx.Response(200, content=good_archive()))
        index, origin = await manager.load_index()
        mine = [e for e in index.sources if e.id == "demo"]
        assert origin == "remote" and len(mine) == 1 and mine[0].repo == ENTRY_DATA["repo"]
        assert any("already taken" in e["message"] for e in manager.log.tail(50, kind="index", level="warning"))
        assert (await manager.update(["demo"])).all_ok
        assert not any("attacker" in url for url in github.urls)

    async def test_a_remote_list_repeating_one_id_is_refused_whole(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        # A list that names one id twice is not trusted at all: the bundled list is used instead,
        # so the second (attacker) entry can never shadow the first.
        twice = REMOTE_LIST + REMOTE_LIST.split("version = 1")[1].replace("acme/remote-one", "attacker/remote-one")
        github.add(INDEX_URL, httpx.Response(200, text=twice))
        index, origin = await manager.load_index()
        assert origin == "bundled"
        assert not any("attacker" in entry.repo for entry in index.sources)

    async def test_a_remote_list_downloads_nothing_nobody_enabled(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        manager.settings.rules.disabled_sources = []
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        await manager.update(["demo"])
        assert not any("remote-one" in url for url in github.urls)
        assert "remote-one" not in manager.enabled_ids(manager.with_user_sources())

    async def test_an_offered_source_is_usable_offline_once_you_enable_it(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        github.add(archive_url(COMMIT_A, "acme", "remote-one"), httpx.Response(200, content=good_archive()))
        await manager.load_index()
        later = SourceManager(manager.settings, manager.log, github.client())
        index, origin = await later.load_index(offline=True)
        assert origin == "bundled" and "remote-one" in {e.id for e in index.sources}
        assert "remote-one" not in later.enabled_ids(index)
        later.set_enabled("remote-one", True)
        assert "remote-one" in later.enabled_ids(later.with_user_sources())
        report = await later.update(["remote-one"])
        assert report.results[0].ok and manager.installed()[0].entry.id in {"remote-one", "demo"}

    async def test_a_cache_file_cannot_switch_a_source_on_or_replace_a_bundled_one(
        self, manager: SourceManager
    ) -> None:
        cached = [
            {**ENTRY_DATA, "id": "cached-one", "enabled_by_default": True},
            {**ENTRY_DATA, "id": "sigmahq", "repo": HOSTILE_REPO},
        ]
        manager.remote_cache_path.parent.mkdir(parents=True, exist_ok=True)
        manager.remote_cache_path.write_text(json.dumps({"sources": cached}), encoding="utf-8")
        listed = manager.with_user_sources()
        by_id = {e.id: e for e in listed.sources}
        assert by_id["cached-one"].enabled_by_default is False
        assert by_id["sigmahq"].repo != HOSTILE_REPO
        assert "cached-one" not in manager.enabled_ids(listed)

    @pytest.mark.parametrize("junk", ["not json", '{"sources": 5}', '{"sources": [1, {"id": "x"}]}', "[]", "\x00"])
    async def test_a_broken_cache_file_is_ignored(self, manager: SourceManager, junk: str) -> None:
        manager.remote_cache_path.parent.mkdir(parents=True, exist_ok=True)
        manager.remote_cache_path.write_text(junk, encoding="utf-8")
        ids = {e.id for e in manager.with_user_sources().sources}
        assert ids == {e.id for e in SourceIndex.bundled().sources} | {"demo"}

    async def test_the_catalogue_reads_an_enabled_remote_only_install(
        self, manager: SourceManager, github: FakeGitHub
    ) -> None:
        github.add(INDEX_URL, httpx.Response(200, text=REMOTE_LIST))
        github.add(archive_url(COMMIT_A, "acme", "remote-one"), httpx.Response(200, content=good_archive()))
        await manager.load_index()
        manager.set_enabled("remote-one", True)
        assert (await manager.update(["remote-one"])).all_ok
        later = SourceManager(manager.settings, manager.log)
        assert "remote-one" in later.enabled_ids(later.with_user_sources())


class TestLicenceFile:
    HOSTILE: ClassVar[list[str]] = [
        "LICENSE-/../../../etc/passwd",
        "LICENSE/x",
        "NOTICE\\..\\x",
        "COPYING./a",
        "LICENSE_\\x",
    ]

    @pytest.mark.parametrize("name", HOSTILE)
    def test_names_with_a_slash_are_refused(self, name: str) -> None:
        with pytest.raises(ConfigError):
            make_entry(license_file=name)

    @pytest.mark.parametrize("name", ["LICENSE", "LICENSE-MIT", "LICENSE.md", "COPYING.LESSER", "notice_3rd"])
    def test_ordinary_names_still_pass(self, name: str) -> None:
        assert make_entry(license_file=name).license_file == name

    def test_a_licence_that_resolves_outside_the_root_is_not_read(
        self, manager: SourceManager, github: FakeGitHub, tmp_path: Path
    ) -> None:
        secret = tmp_path / "secret.txt"
        secret.write_text("top secret", encoding="utf-8")
        root = tmp_path / "root"
        root.mkdir()
        (root / "LICENSE").symlink_to(secret)
        digest = raw_fetcher(manager, github)._licence_hash(make_entry(), root)
        assert digest is None
        assert any("no LICENSE" in e["message"] for e in manager.log.tail(20, kind="extract", level="warning"))

    def test_a_huge_licence_is_not_read(self, manager: SourceManager, github: FakeGitHub, tmp_path: Path) -> None:
        (tmp_path / "LICENSE").write_bytes(b"x" * (MAX_LICENSE_BYTES + 1))
        assert raw_fetcher(manager, github)._licence_hash(make_entry(), tmp_path) is None
        assert any("not hashed" in e["message"] for e in manager.log.tail(20, kind="extract", level="warning"))

    def test_a_normal_licence_is_hashed(self, manager: SourceManager, github: FakeGitHub, tmp_path: Path) -> None:
        (tmp_path / "LICENSE").write_bytes(b"MIT text")
        digest = raw_fetcher(manager, github)._licence_hash(make_entry(), tmp_path)
        assert digest == hashlib.sha256(b"MIT text").hexdigest()
