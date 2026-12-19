"""The source list: parsing, validation, switching sources on and off, user sources and credits."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from gva.errors import ConfigError
from gva.rules.audit import RulesLog
from gva.rules.sources import RuleSourceEntry, SourceIndex, SourceManager
from gva.settings import Settings
from tests.rules.sources_fakes import ENTRY_DATA, make_entry

REPO_ROOT = Path(__file__).resolve().parents[2]

ENTRY_TOML = """
[[sources]]
id = "demo"
name = "Demo rules"
repo = "https://github.com/acme/demo-rules"
ref = "{ref}"
license = "{license}"
license_url = "https://example.org/licence"
credit = "The Acme team"
homepage = "https://example.org/demo"
enabled_by_default = true
{folders}
"""
FOLDERS = '[[sources.folders]]\npath = "rules/web"\nformat = "sigma"\n'


def toml_text(**changes: str) -> str:
    values = {"ref": "a" * 40, "license": "MIT", "folders": FOLDERS, **changes}
    return "version = 1\n" + ENTRY_TOML.format(**values)


@pytest.fixture
def manager() -> SourceManager:
    settings = Settings()
    return SourceManager(settings, RulesLog.default(settings))


class TestBundledList:
    def test_bundled_list_is_valid_and_pinned(self) -> None:
        index = SourceIndex.bundled()
        assert [entry.id for entry in index.sources] == ["sigmahq", "owasp-crs", "elastic", "wazuh"]
        for entry in index.sources:
            assert re.fullmatch(r"[0-9a-f]{40}", entry.ref)
            assert entry.repo.startswith("https://github.com/")
            assert entry.license_url.startswith("https://")
            assert entry.license_sha256 and entry.credit and entry.folders

    def test_elastic_and_wazuh_are_opt_in_and_name_their_licence(self) -> None:
        by_id = {entry.id: entry for entry in SourceIndex.bundled().sources}
        assert by_id["sigmahq"].enabled_by_default and by_id["owasp-crs"].enabled_by_default
        assert not by_id["elastic"].enabled_by_default and "Elastic License 2.0" in by_id["elastic"].note
        assert not by_id["wazuh"].enabled_by_default and "GPL" in by_id["wazuh"].note
        assert by_id["wazuh"].auto_bump is False

    def test_folder_formats_and_field_maps(self) -> None:
        by_id = {entry.id: entry for entry in SourceIndex.bundled().sources}
        assert {(f.format.value, f.fieldmap) for f in by_id["sigmahq"].folders} == {("sigma", "sigma")}
        assert {(f.format.value, f.fieldmap) for f in by_id["owasp-crs"].folders} == {("modsecurity", None)}
        assert {(f.format.value, f.fieldmap) for f in by_id["elastic"].folders} == {("elastic_toml", "ecs")}
        assert [(f.path, f.format.value, f.fieldmap) for f in by_id["wazuh"].folders] == [
            ("ruleset/rules", "wazuh_xml", "wazuh")
        ]

    def test_repository_copy_matches_bundled_copy(self) -> None:
        top = (REPO_ROOT / "rules" / "sources.toml").read_text(encoding="utf-8")
        bundled = (REPO_ROOT / "src" / "gva" / "data" / "rules" / "sources.toml").read_text(encoding="utf-8")
        assert top == bundled


class TestParse:
    def test_minimal_valid_list(self) -> None:
        index = SourceIndex.parse(toml_text(), "test")
        assert index.sources[0].id == "demo" and index.sources[0].folders[0].include == ["**/*"]

    @pytest.mark.parametrize(
        ("changes", "problem"),
        [
            ({"ref": "main"}, "40 character"),
            ({"ref": "A" * 40}, "40 character"),
            ({"license": "not a licence!!"}, "SPDX"),
            ({"license": ""}, "SPDX"),
            ({"folders": ""}, "folders"),
        ],
    )
    def test_bad_entries_are_config_errors(self, changes: dict[str, str], problem: str) -> None:
        with pytest.raises(ConfigError, match=problem):
            SourceIndex.parse(toml_text(**changes), "test")

    @pytest.mark.parametrize(
        "repo",
        [
            "http://github.com/acme/demo",
            "HTTP://github.com/acme/demo",
            "ftp://github.com/acme/demo",
            "https://gitlab.com/acme/demo",
            "https://github.com.evil.example/acme/demo",
            "https://github.com@evil.example/acme/demo",
            "https://user:pw@github.com/acme/demo",
            "https://github.com:8443/acme/demo",
            "https://github.com/acme",
            "https://github.com/acme/demo/extra",
            "https://github.com/acme/demo?x=1",
            "https://github.com/acme/..",
            "https://github.com//demo",
            "github.com/acme/demo",
            "",
        ],
    )
    def test_repo_must_be_https_github(self, repo: str) -> None:
        with pytest.raises(ConfigError):
            make_entry(repo=repo)

    def test_scheme_is_compared_case_insensitively_and_normalised(self) -> None:
        assert make_entry(repo="HTTPS://GitHub.com/acme/demo-rules").repo == "https://github.com/acme/demo-rules"

    def test_http_license_and_homepage_urls_are_refused(self) -> None:
        with pytest.raises(ConfigError):
            make_entry(license_url="http://example.org/l")
        with pytest.raises(ConfigError):
            make_entry(homepage="HTTP://example.org")

    @pytest.mark.parametrize("source_id", ["gva", "local", "Sigma", "a", "x" * 33, "-lead", "has space", "dot.s", ""])
    def test_bad_or_reserved_ids(self, source_id: str) -> None:
        with pytest.raises(ConfigError):
            make_entry(id=source_id)

    def test_duplicate_ids_refuse_the_whole_list(self) -> None:
        text = toml_text() + ENTRY_TOML.format(ref="b" * 40, license="MIT", folders=FOLDERS)
        with pytest.raises(ConfigError, match="appears twice"):
            SourceIndex.parse(text, "test")

    @pytest.mark.parametrize(
        "text", ["", "version = 2\n", "version = 1\n", "version = 1\nsources = 3\n", "not toml [[["]
    )
    def test_broken_lists(self, text: str) -> None:
        with pytest.raises(ConfigError):
            SourceIndex.parse(text, "test")

    def test_unknown_keys_are_refused(self) -> None:
        with pytest.raises(ConfigError):
            SourceIndex.parse(toml_text() + 'colour = "red"\n', "test")

    @pytest.mark.parametrize("path", ["", "/etc", "../up", "a/../b", "a//b", "a\\b", "C:/x", ".", "a/./b"])
    def test_folder_paths_must_be_plain_relative(self, path: str) -> None:
        data = {**ENTRY_DATA, "folders": [{"path": path, "format": "sigma"}]}
        with pytest.raises(ConfigError):
            RuleSourceEntry.from_data(data, "test")

    def test_unknown_format_and_non_table_entries(self) -> None:
        with pytest.raises(ConfigError):
            make_entry(folders=[{"path": "a", "format": "yaraml"}])
        with pytest.raises(ConfigError, match="table"):
            RuleSourceEntry.from_data(["not", "a", "table"], "test")

    def test_licence_file_must_be_a_licence_name(self) -> None:
        with pytest.raises(ConfigError):
            make_entry(license_file="../../etc/passwd")
        assert make_entry(license_file="LICENSE.txt").license_file == "LICENSE.txt"

    def test_branch_names(self) -> None:
        for bad in ["", "a..b", "-x", "a b", "x/", "x.lock"]:
            with pytest.raises(ConfigError):
                make_entry(branch=bad)
        assert make_entry(branch="release/4.14").branch == "release/4.14"


class TestFolderMatching:
    def test_wants_uses_include_and_exclude_inside_the_folder(self) -> None:
        folder = make_entry().folders[0]
        assert folder.wants("rules/web/a.yml") and folder.wants("rules/web/deep/b.yml")
        assert not folder.wants("rules/web/skip_x.yml")
        assert not folder.wants("rules/webx/a.yml") and not folder.wants("rules/web") and not folder.wants("docs/a.yml")


class TestEnabling:
    def test_defaults_come_from_the_list(self, manager: SourceManager) -> None:
        assert manager.enabled_ids(SourceIndex.bundled()) == ["sigmahq", "owasp-crs"]

    def test_settings_then_state_decide(self, manager: SourceManager) -> None:
        manager.settings.rules.enabled_sources = ["elastic"]
        manager.settings.rules.disabled_sources = ["sigmahq"]
        index = SourceIndex.bundled()
        assert manager.enabled_ids(index) == ["owasp-crs", "elastic"]
        manager.set_enabled("sigmahq", True)
        manager.set_enabled("elastic", False)
        assert manager.enabled_ids(index) == ["sigmahq", "owasp-crs"]

    def test_state_file_is_plain_toml_and_toggles_back(self, manager: SourceManager) -> None:
        manager.set_enabled("wazuh", True)
        manager.set_enabled("wazuh", False)
        text = manager.state_path.read_text(encoding="utf-8")
        assert "enabled = []" in text and 'disabled = ["wazuh"]' in text

    def test_unknown_ids_in_settings_are_ignored(self, manager: SourceManager) -> None:
        manager.settings.rules.enabled_sources = ["nope"]
        assert "nope" not in manager.enabled_ids(SourceIndex.bundled())

    @pytest.mark.parametrize("bad", ["", "Bad", "a\nb", 'x"y', "../x", "x" * 80])
    def test_set_enabled_refuses_bad_ids(self, manager: SourceManager, bad: str) -> None:
        with pytest.raises(ConfigError):
            manager.set_enabled(bad, True)
        assert not manager.state_path.exists()

    @pytest.mark.parametrize("junk", [b"\xff\xfe", b"enabled = [", b"enabled = 5\ndisabled = [1, 2]\n"])
    def test_unreadable_state_is_ignored_with_a_warning(self, manager: SourceManager, junk: bytes) -> None:
        manager.state_path.parent.mkdir(parents=True, exist_ok=True)
        manager.state_path.write_bytes(junk)
        assert manager.enabled_ids(SourceIndex.bundled()) == ["sigmahq", "owasp-crs"]


class TestUserSources:
    def test_add_and_remove_round_trip(self, manager: SourceManager) -> None:
        manager.add_user_source(make_entry())
        assert [e.id for e in manager._user_entries()] == ["demo"]
        saved: dict[str, Any] = json.loads(manager.user_sources_path.read_text(encoding="utf-8"))
        assert saved["sources"][0]["repo"] == "https://github.com/acme/demo-rules"
        manager.remove_user_source("demo")
        assert manager._user_entries() == []

    def test_duplicates_and_missing(self, manager: SourceManager) -> None:
        manager.add_user_source(make_entry())
        with pytest.raises(ConfigError, match="already exists"):
            manager.add_user_source(make_entry())
        with pytest.raises(ConfigError, match="already exists"):
            manager.add_user_source(make_entry(id="sigmahq"))
        with pytest.raises(ConfigError, match="no source of yours"):
            manager.remove_user_source("ghost")

    def test_corrupt_user_file_is_logged_not_fatal_when_reading(self, manager: SourceManager) -> None:
        manager.user_sources_path.parent.mkdir(parents=True, exist_ok=True)
        manager.user_sources_path.write_text("{not json", encoding="utf-8")
        assert manager._user_entries() == []
        assert manager.log.tail(kind="index", level="error")
        with pytest.raises(ConfigError):
            manager.add_user_source(make_entry())

    def test_settings_sources_are_used_and_bad_ones_logged(self, manager: SourceManager) -> None:
        http_source = {**ENTRY_DATA, "id": "other", "repo": "http://github.com/a/b"}
        manager.settings.rules.sources = [ENTRY_DATA, http_source, "junk"]  # type: ignore[list-item]
        assert [e.id for e in manager._user_entries()] == ["demo"]
        assert len(manager.log.tail(kind="index", level="error")) == 2


class TestCredits:
    def test_every_source_is_credited_with_its_licence(self, manager: SourceManager) -> None:
        rows = {row["id"]: row for row in manager.credits()}
        assert set(rows) == {"sigmahq", "owasp-crs", "elastic", "wazuh"}
        assert rows["sigmahq"]["license"] == "DRL-1.1" and rows["sigmahq"]["commit"] == ""
        assert all(row["credit"] and row["license_url"].startswith("https://") for row in rows.values())
