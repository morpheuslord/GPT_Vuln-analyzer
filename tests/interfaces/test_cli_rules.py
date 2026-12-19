"""``gva rules``: every command's output and exit code, against a canned GitHub and a stand-in catalogue.

Nothing here touches the network or the user's data folder: ``build_context`` is pointed at a
temporary data dir and a mock transport. The rule loaders and the catalogue have their own tests.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from gva.core.evidence import Severity
from gva.interfaces.cli import rules as rules_cli
from gva.interfaces.cli.console import Console
from gva.rules.model import LogSource, Provenance, RuleFormat, RuleSpec
from gva.rules.sources import SourceIndex
from gva.settings import Settings
from tests.rules.sources_fakes import (
    COMMIT_A,
    COMMIT_B,
    ENTRY_DATA,
    FakeGitHub,
    archive_url,
    good_archive,
    head_url,
    install_stand_in_loader,
)

runner = CliRunner()
RULE_ID = "sigmahq:abc"


def run(*args: str) -> Any:
    return runner.invoke(rules_cli.app, list(args))


def spec(rule_id: str = RULE_ID, source: str = "sigmahq", level: Severity = Severity.HIGH) -> RuleSpec:
    return RuleSpec(
        id=rule_id,
        local_id=rule_id.split(":")[-1],
        title=f"Title of {rule_id}",
        author="Jane Doe",
        level=level,
        logsource=LogSource(category="webserver"),
        detection={"selection": {"a": 1}, "condition": "selection"},
        provenance=Provenance(
            source_id=source,
            source_name=source.title(),
            license="DRL-1.1",
            credit="SigmaHQ and contributors",
            repo="https://github.com/SigmaHQ/sigma",
            commit=COMMIT_A,
            format=RuleFormat.SIGMA,
        ),
    )


class FakeCatalogue:
    """The slice of ``RuleCatalogue`` the commands read."""

    def __init__(self) -> None:
        self.entries = [
            SimpleNamespace(spec=spec(), compiled=object(), origin="source", file="rules/web/abc.yml", replaced=[]),
            SimpleNamespace(
                spec=spec("local:mine", "local", Severity.LOW),
                compiled=None,
                origin="local",
                file="/home/me/rules/mine.yml",
                replaced=[RULE_ID],
            ),
        ]
        self.skipped = [SimpleNamespace(rule_id="local:mine", reason="unmapped field X")]

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "id": RULE_ID,
                "title": "Web shell",
                "level": "high",
                "source": "sigmahq",
                "format": "sigma",
                "enabled": True,
                "logsource": {"category": "webserver"},
            },
            {
                "id": "local:mine",
                "title": "My rule",
                "level": "low",
                "source": "local",
                "format": "native",
                "enabled": False,
                "logsource": {"category": "firewall"},
            },
            {"id": "GVA-ING-001", "title": "Impossible travel", "level": "high", "source": "gva", "format": "python"},
        ]

    def get(self, rule_id: str) -> Any:
        return next((entry for entry in self.entries if entry.spec.id == rule_id), None)


@pytest.fixture
def github() -> FakeGitHub:
    fake = FakeGitHub()
    fake.add(archive_url(COMMIT_A), httpx.Response(200, content=good_archive()))
    return fake


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    found = Settings(data_dir=tmp_path / "data")
    found.rules.sources = [ENTRY_DATA]
    found.rules.disabled_sources = [entry.id for entry in SourceIndex.bundled().sources]
    return found


@pytest.fixture(autouse=True)
def context(settings: Settings, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch) -> None:
    install_stand_in_loader(monkeypatch)

    def build(quiet: bool = False, no_color: bool = False, verbose: bool = False, show_log: bool = True) -> Any:
        return rules_cli.RulesContext(
            settings, Console(no_color=no_color, quiet=quiet), verbose, show_log and not quiet, github.client()
        )

    monkeypatch.setattr(rules_cli, "build_context", build)
    monkeypatch.setattr(rules_cli.RulesContext, "catalogue", lambda self, extra_dirs=None: FakeCatalogue())


class TestUpdate:
    def test_installs_and_says_what_happened(self, settings: Settings) -> None:
        out = run("update", "demo")
        assert out.exit_code == 0
        assert "demo: ok" in out.output and COMMIT_A[:12] in out.output
        assert (settings.rules.dir(settings) / "sources" / "demo" / COMMIT_A).is_dir()
        assert (settings.rules.dir(settings) / "rules.log").is_file()

    def test_default_updates_every_enabled_source(self) -> None:
        assert "demo: ok" in run("update").output

    def test_offline_with_nothing_installed_fails_and_downloads_nothing(self, github: FakeGitHub) -> None:
        out = run("update", "demo", "--offline")
        assert out.exit_code == 3 and "FAILED" in out.output and "offline" in out.output
        assert github.requests == []

    def test_offline_reindexes_what_is_installed(self, github: FakeGitHub) -> None:
        run("update", "demo")
        seen = len(github.requests)
        out = run("update", "demo", "--offline")
        assert out.exit_code == 0 and "demo: ok" in out.output and len(github.requests) == seen

    def test_unknown_source_is_a_usage_error_not_a_crash(self) -> None:
        out = run("update", "nope")
        assert out.exit_code == 2 and "no source called" in out.output

    def test_failed_download_exits_3_and_keeps_going(self, github: FakeGitHub) -> None:
        github.routes.clear()
        out = run("update", "demo")
        assert out.exit_code == 3 and "demo: FAILED" in out.output

    def test_latest_uses_the_resolved_commit(self, github: FakeGitHub) -> None:
        github.add(head_url(), httpx.Response(200, text=COMMIT_B))
        github.add(archive_url(COMMIT_B), httpx.Response(200, content=good_archive()))
        out = run("update", "demo", "--latest")
        assert out.exit_code == 0 and COMMIT_B[:12] in out.output

    def test_http_source_in_settings_is_refused_and_nothing_is_fetched(
        self, settings: Settings, github: FakeGitHub
    ) -> None:
        settings.rules.sources = [{**ENTRY_DATA, "id": "plain", "repo": "http://github.com/acme/plain"}]
        out = run("update", "plain")
        assert out.exit_code == 2 and "no source called" in out.output
        assert not any("plain" in url for url in github.urls)
        assert "https" in run("log", "--level", "error").output

    def test_quiet_shows_only_errors(self) -> None:
        out = run("update", "demo", "--quiet")
        assert out.exit_code == 0 and "demo: ok" not in out.output


class TestSources:
    def test_sources_lists_state_without_the_network(self, github: FakeGitHub) -> None:
        out = run("sources", "--json")
        rows = {row["id"]: row for row in json.loads(out.output)}
        assert out.exit_code == 0 and rows["demo"]["enabled"] is True and rows["demo"]["installed"] is False
        assert github.requests == []

    def test_sources_text_after_install(self) -> None:
        run("update", "demo")
        out = run("sources")
        assert out.exit_code == 0 and "demo" in out.output and COMMIT_A[:12] in out.output

    def test_disable_then_enable(self) -> None:
        assert run("source", "disable", "demo").exit_code == 0
        rows = {row["id"]: row for row in json.loads(run("sources", "--json").output)}
        assert rows["demo"]["enabled"] is False
        assert run("source", "enable", "demo").exit_code == 0
        rows = {row["id"]: row for row in json.loads(run("sources", "--json").output)}
        assert rows["demo"]["enabled"] is True

    def test_a_source_the_last_remote_list_offered_can_be_enabled_and_updated(
        self, settings: Settings, github: FakeGitHub
    ) -> None:
        cache = settings.rules.dir(settings) / "remote_sources.json"
        cache.parent.mkdir(parents=True, exist_ok=True)
        offered = {**ENTRY_DATA, "id": "offered", "repo": "https://github.com/acme/offered", "enabled_by_default": True}
        cache.write_text(json.dumps({"sources": [offered]}), encoding="utf-8")
        github.add(archive_url(COMMIT_A, "acme", "offered"), httpx.Response(200, content=good_archive()))
        rows = {row["id"]: row for row in json.loads(run("sources", "--json").output)}
        assert rows["offered"]["enabled"] is False
        assert run("source", "enable", "offered").exit_code == 0
        assert run("update", "offered").exit_code == 0

    @pytest.mark.parametrize("bad", ["nope", "../etc", "", "DEMO", "a" * 80])
    def test_enable_unknown_or_hostile_ids_is_a_usage_error(self, bad: str) -> None:
        assert run("source", "enable", bad).exit_code == 2

    def test_add_by_commit(self) -> None:
        out = run(
            "source",
            "add",
            "https://github.com/acme/extra-rules",
            "--path",
            "rules",
            "--format",
            "sigma",
            "--ref",
            COMMIT_B,
            "--license",
            "MIT",
            "--credit",
            "Acme",
        )
        assert out.exit_code == 0 and "extra-rules" in out.output
        rows = {row["id"]: row for row in json.loads(run("sources", "--json").output)}
        assert rows["extra-rules"]["license"] == "MIT"
        assert "Acme" in run("credits").output

    def test_add_by_branch_resolves_the_commit(self, github: FakeGitHub) -> None:
        github.add(head_url("dev", "acme", "extra-rules"), httpx.Response(200, text=COMMIT_B))
        out = run(
            "source",
            "add",
            "https://github.com/acme/extra-rules",
            "--path",
            "rules",
            "--format",
            "native",
            "--ref",
            "dev",
            "--id",
            "mine",
        )
        assert out.exit_code == 0 and COMMIT_B[:12] in out.output

    @pytest.mark.parametrize(
        "repo",
        [
            "http://github.com/acme/x",
            "HTTP://github.com/acme/x",
            "https://gitlab.com/acme/x",
            "https://evil.example/acme/x",
            "git@github.com:acme/x.git",
            "https://user:pw@github.com/acme/x",
            "https://github.com/acme/x/../../y",
            "not a url",
        ],
    )
    def test_add_refuses_non_https_and_non_github_repos(
        self, repo: str, settings: Settings, github: FakeGitHub
    ) -> None:
        out = run("source", "add", repo, "--path", "rules", "--format", "sigma")
        assert out.exit_code == 2 and "repo" in out.output
        assert not (settings.rules.dir(settings) / "user_sources.json").exists()
        assert github.requests == []

    @pytest.mark.parametrize("path", ["/etc", "../x", "a/../b", "C:/x", ""])
    def test_add_refuses_hostile_folders(self, path: str) -> None:
        out = run("source", "add", "https://github.com/acme/x", "--path", path, "--format", "sigma", "--ref", COMMIT_A)
        assert out.exit_code == 2

    def test_add_unknown_format_is_a_usage_error(self) -> None:
        out = run("source", "add", "https://github.com/acme/x", "--path", "r", "--format", "yara")
        assert out.exit_code == 2

    def test_add_duplicate_id_is_refused(self) -> None:
        out = run(
            "source",
            "add",
            "https://github.com/acme/x",
            "--path",
            "r",
            "--format",
            "sigma",
            "--ref",
            COMMIT_A,
            "--id",
            "demo",
        )
        assert out.exit_code == 2 and "already exists" in out.output

    def test_add_unreachable_branch_is_a_runtime_error(self, github: FakeGitHub) -> None:
        out = run("source", "add", "https://github.com/acme/x", "--path", "r", "--format", "sigma", "--ref", "gone")
        assert out.exit_code == 3

    def test_remove_a_source_of_yours_and_unknown_ones(self) -> None:
        run("source", "add", "https://github.com/acme/x", "--path", "r", "--format", "sigma", "--ref", COMMIT_A)
        # The id is the repository name ("x"), padded to the two characters an id needs.
        assert run("source", "remove", "xx").exit_code == 0
        assert run("source", "remove", "xx").exit_code == 2
        assert run("source", "remove", "sigmahq").exit_code == 2


class TestCredits:
    def test_credits_json_names_licence_and_commit(self) -> None:
        run("update", "demo")
        rows = {row["id"]: row for row in json.loads(run("credits", "--json").output)}
        assert rows["demo"]["commit"] == COMMIT_A and rows["demo"]["license"] == "Apache-2.0"
        assert rows["sigmahq"]["commit"] == "" and rows["sigmahq"]["credit"]

    def test_credits_text_says_when_not_installed(self) -> None:
        out = run("credits")
        assert out.exit_code == 0 and "not installed" in out.output and "SigmaHQ" in out.output


class TestLog:
    def test_log_shows_what_update_did(self) -> None:
        run("update", "demo")
        out = run("log", "--kind", "install")
        assert out.exit_code == 0 and "demo" in out.output

    def test_log_json_filters_and_tail(self) -> None:
        run("update", "demo")
        events = json.loads(run("log", "--json", "--source", "demo", "--tail", "2").output)
        assert 0 < len(events) <= 2 and all(event["source"] == "demo" for event in events)

    def test_log_with_no_log_yet_is_empty_not_an_error(self) -> None:
        out = run("log", "--json")
        assert out.exit_code == 0 and json.loads(out.output) == []

    @pytest.mark.parametrize("tail", ["0", "-5"])
    def test_log_absurd_tail_gives_nothing(self, tail: str) -> None:
        run("update", "demo")
        assert json.loads(run("log", "--json", "--tail", tail).output) == []

    def test_log_survives_a_garbled_file(self, settings: Settings) -> None:
        log = settings.rules.dir(settings) / "rules.log"
        log.parent.mkdir(parents=True)
        log.write_bytes(b'\xff\xfe not json\n{"kind": "x", "message": "ok"}\n[1,2]\n')
        out = run("log", "--json")
        assert out.exit_code == 0 and [e["kind"] for e in json.loads(out.output) if "kind" in e][-1] == "x"


class TestListAndShow:
    def test_list_shows_every_rule(self) -> None:
        out = run("list")
        assert out.exit_code == 0 and RULE_ID in out.output and "GVA-ING-001" in out.output and "3 rules" in out.output
        assert "(off)" in out.output

    @pytest.mark.parametrize(
        ("args", "expected"),
        [
            (["--source", "sigmahq"], [RULE_ID]),
            (["--format", "native"], ["local:mine"]),
            (["--level", "HIGH"], [RULE_ID, "GVA-ING-001"]),
            (["--logsource", "firewall"], ["local:mine"]),
            (["--search", "web shell"], [RULE_ID]),
            (["--disabled"], ["local:mine"]),
            (["--enabled", "--source", "local"], []),
            (["--search", "zzz-nothing"], []),
        ],
    )
    def test_list_filters(self, args: list[str], expected: list[str]) -> None:
        rows = json.loads(run("list", "--json", *args).output)
        assert [row["id"] for row in rows] == expected

    def test_list_json_is_clean_on_stdout(self) -> None:
        out = run("list", "--json")
        assert out.exit_code == 0 and isinstance(json.loads(out.output), list)

    def test_show_a_rule_with_provenance_and_file(self) -> None:
        out = run("show", RULE_ID)
        assert out.exit_code == 0
        for text in ("Jane Doe", "DRL-1.1", "SigmaHQ and contributors", "rules/web/abc.yml", "runs: yes"):
            assert text in out.output

    def test_show_says_which_rule_it_replaced_and_why_it_cannot_run(self) -> None:
        out = run("show", "local:mine")
        assert RULE_ID in out.output and "unmapped field X" in out.output and "runs: no" in out.output

    def test_show_json(self) -> None:
        data = json.loads(run("show", RULE_ID, "--json").output)
        assert data["origin"] == "source" and data["runnable"] is True and data["rule"]["id"] == RULE_ID

    @pytest.mark.parametrize("bad", ["nope", "", "sigmahq:*", "x" * 5000, "\x1b[31mred"])
    def test_show_unknown_ids_are_usage_errors(self, bad: str) -> None:
        out = run("show", bad)
        assert out.exit_code == 2 and "no rule called" in out.output


SIGMA = """title: Demo
id: 11111111-1111-1111-1111-111111111111
status: test
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: '../'
    condition: selection
level: high
"""


class TestCheck:
    def test_missing_path_is_a_usage_error(self, tmp_path: Path) -> None:
        out = run("check", str(tmp_path / "nope.yml"))
        assert out.exit_code == 2 and "no such file" in out.output

    def test_no_paths_is_a_usage_error(self) -> None:
        assert run("check").exit_code == 2

    def test_a_broken_file_is_reported_and_exits_1(self, tmp_path: Path) -> None:
        bad = tmp_path / "broken.yml"
        bad.write_text("title: [unclosed\n  - : :", encoding="utf-8")
        out = run("check", str(bad))
        assert out.exit_code == 1 and "PROBLEM" in out.output and "broken.yml" in out.output

    def test_a_good_file_and_a_bad_one_in_a_folder(self, tmp_path: Path) -> None:
        (tmp_path / "good.yml").write_text(SIGMA, encoding="utf-8")
        (tmp_path / "bad.yml").write_text("title: [", encoding="utf-8")
        out = run("check", str(tmp_path), "--format", "sigma", "--json")
        report = json.loads(out.output)[0]
        by_file = {item["file"]: item for item in report}
        # The stand-in loader leaves the rule's own path empty, so the good rule is counted under the folder name.
        assert out.exit_code == 1 and by_file["bad.yml"]["problems"] and sum(item["rules"] for item in report) == 1

    def test_unknown_suffix_is_reported_not_crashed(self, tmp_path: Path) -> None:
        odd = tmp_path / "rules.bin"
        odd.write_bytes(b"\x00\x01\x02")
        out = run("check", str(odd))
        assert out.exit_code == 1 and "no loader" in out.output

    @pytest.mark.parametrize("content", [b"", b"\xff\xfe\x00garbage", b"null", b"[]", b"a: " * 50_000])
    def test_absurd_content_never_crashes(self, tmp_path: Path, content: bytes) -> None:
        odd = tmp_path / "odd.yml"
        odd.write_bytes(content)
        out = run("check", str(odd))
        assert out.exit_code in (0, 1) and (out.exception is None or isinstance(out.exception, SystemExit))

    def test_a_symlinked_rule_is_not_followed(self, tmp_path: Path) -> None:
        target = tmp_path / "real.yml"
        target.write_text(SIGMA, encoding="utf-8")
        link = tmp_path / "link.yml"
        link.symlink_to(target)
        out = run("check", str(link), "--format", "sigma")
        assert out.exit_code == 1 and "symbolic" in out.output

    def test_an_oversized_file_is_refused(self, tmp_path: Path) -> None:
        big = tmp_path / "big.yml"
        big.write_text("# " + "x" * 1_100_000, encoding="utf-8")
        out = run("check", str(big), "--format", "sigma")
        assert out.exit_code == 1 and "larger" in out.output
