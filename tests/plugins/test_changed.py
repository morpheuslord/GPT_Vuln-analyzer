"""The diff-based test selector, exercised through real pytest runs inside throwaway git repos."""

import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.plugins.changed import AffectedMap, AffectedMapError, ChangedFilesError, Selection, changed_files

AFFECTED_TOML = """
[full_suite]
globs = ["src/gva/core/**", "pyproject.toml", "tests/conftest.py", "tests/affected.toml"]

[[map]]
src = "src/gva/intel/**"
tests = ["tests/intel"]

[[map]]
src = "src/gva/store/**"
tests = ["tests/store", "tests/intel/test_shared.py"]
"""

PASSING_TEST = "def test_ok():\n    pass\n"

BASE_FILES = {
    "tests/affected.toml": AFFECTED_TOML,
    "src/gva/core/engine.py": "X = 1\n",
    "src/gva/intel/dns.py": "X = 1\n",
    "src/gva/store/db.py": "X = 1\n",
    "src/gva/extra/odd.py": "X = 1\n",
    "tests/intel/test_dns.py": PASSING_TEST,
    "tests/intel/test_shared.py": PASSING_TEST,
    "tests/store/test_db.py": PASSING_TEST,
    "tests/misc/test_misc.py": PASSING_TEST,
    "docs/guide.md": "hello\n",
}


class GitSandbox:
    """A temporary git repo with a `main` branch holding BASE_FILES."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],  # noqa: S607
            cwd=self.path,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout

    def write(self, name: str, text: str = "X = 2\n") -> None:
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def commit_all(self, message: str = "change") -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def init_with_base(self) -> "GitSandbox":
        self.git("init", "-q", "-b", "main")
        (self.path / ".gitignore").write_text(".pytest_cache/\n__pycache__/\n")
        for name, text in BASE_FILES.items():
            self.write(name, text)
        self.commit_all("base")
        self.git("checkout", "-q", "-b", "feature")
        return self


@pytest.fixture
def sandbox(pytester: pytest.Pytester) -> GitSandbox:
    return GitSandbox(pytester.path).init_with_base()


@pytest.fixture
def run(pytester: pytest.Pytester) -> Callable[..., pytest.RunResult]:
    def _run(*args: str) -> pytest.RunResult:
        return pytester.runpytest_subprocess(
            "-p",
            "tests.plugins.changed",
            "-v",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:hypothesispytest",
            "-p",
            "no:cov",
            "-p",
            "no:respx",
            "-p",
            "no:anyio",
            *args,
        )

    return _run


def ran(result: pytest.RunResult) -> set[str]:
    """File paths of every test that reported PASSED."""
    return {line.split("::")[0] for line in result.outlines if "PASSED" in line}


@pytest.fixture(autouse=True)
def plugin_importable(monkeypatch: pytest.MonkeyPatch) -> None:
    """The subprocess needs the repo root on its path to import the plugin module."""
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2]))


def test_core_change_runs_all(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/core/engine.py")
    sandbox.commit_all()
    result = run("--changed-since", "main")
    assert result.ret == 0
    assert len(ran(result)) == 4
    result.stdout.fnmatch_lines(["*full suite*src/gva/core/engine.py*"])


def test_tool_change_runs_mapped_tests_only(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/intel/dns.py")
    sandbox.commit_all()
    result = run("--changed-since", "main")
    assert result.ret == 0
    assert ran(result) == {"tests/intel/test_dns.py", "tests/intel/test_shared.py"}


def test_map_may_list_a_single_test_file(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/store/db.py")
    sandbox.commit_all()
    assert ran(run("--changed-since", "main")) == {"tests/store/test_db.py", "tests/intel/test_shared.py"}


def test_changed_test_file_runs_itself(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("tests/misc/test_misc.py", PASSING_TEST + "\n\ndef test_two():\n    pass\n")
    sandbox.commit_all()
    result = run("--changed-since", "main")
    assert ran(result) == {"tests/misc/test_misc.py"}
    result.assert_outcomes(passed=2)


def test_changed_fixture_data_runs_its_directory(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("tests/intel/data/sample.json", "{}")
    sandbox.commit_all()
    assert ran(run("--changed-since", "main")) == {"tests/intel/test_dns.py", "tests/intel/test_shared.py"}


def test_unmapped_source_runs_all(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/extra/odd.py")
    sandbox.commit_all()
    result = run("--changed-since", "main")
    assert len(ran(result)) == 4
    result.stdout.fnmatch_lines(["*unmapped: src/gva/extra/odd.py*"])


def test_docs_only_change_runs_nothing_and_exits_zero(
    sandbox: GitSandbox, run: Callable[..., pytest.RunResult]
) -> None:
    sandbox.write("docs/guide.md", "changed\n")
    sandbox.commit_all()
    result = run("--changed-since", "main")
    assert result.ret == 0
    assert ran(result) == set()
    result.stdout.fnmatch_lines(["*No tests affected by changes since main*"])


def test_no_changes_at_all_runs_nothing(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    result = run("--changed-since", "main")
    assert result.ret == 0
    result.stdout.fnmatch_lines(["*No tests affected by changes since main*"])


def test_a_real_test_failure_still_fails(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("tests/misc/test_misc.py", "def test_bad():\n    assert False\n")
    sandbox.commit_all()
    assert run("--changed-since", "main").ret == 1


def test_unknown_ref_runs_all_with_reason(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    result = run("--changed-since", "origin/does-not-exist")
    assert result.ret == 0
    assert len(ran(result)) == 4
    result.stdout.fnmatch_lines(["*full suite*origin/does-not-exist*"])


def test_not_a_git_repo_runs_all(pytester: pytest.Pytester, run: Callable[..., pytest.RunResult]) -> None:
    for name, text in BASE_FILES.items():
        target = pytester.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = run("--changed-since", "main", "tests")
    assert result.ret == 0
    assert len(ran(result)) == 4
    result.stdout.fnmatch_lines(["*full suite*git*"])


def test_deleted_source_file_maps_like_changed(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    (sandbox.path / "src/gva/intel/dns.py").unlink()
    sandbox.commit_all("delete")
    assert ran(run("--changed-since", "main")) == {"tests/intel/test_dns.py", "tests/intel/test_shared.py"}


def test_deleted_unmapped_file_runs_all(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    (sandbox.path / "src/gva/extra/odd.py").unlink()
    sandbox.commit_all("delete")
    assert len(ran(run("--changed-since", "main"))) == 4


def test_rename_counts_both_paths(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.git("mv", "src/gva/store/db.py", "src/gva/intel/db.py")
    sandbox.commit_all("rename")
    selected = ran(run("--changed-since", "main"))
    assert selected == {"tests/intel/test_dns.py", "tests/intel/test_shared.py", "tests/store/test_db.py"}


def test_untracked_new_file_included(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/store/brand_new.py")
    assert ran(run("--changed-since", "main")) == {"tests/store/test_db.py", "tests/intel/test_shared.py"}


def test_staged_and_unstaged_edits_included(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/store/db.py")
    sandbox.git("add", "src/gva/store/db.py")
    sandbox.write("tests/misc/test_misc.py", PASSING_TEST + "# edited\n")
    assert ran(run("--changed-since", "main")) == {
        "tests/store/test_db.py",
        "tests/intel/test_shared.py",
        "tests/misc/test_misc.py",
    }


def test_paths_with_spaces_and_unicode(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/intel/dns über.py")
    sandbox.write("tests/intel/data/sämple file.txt", "x")
    sandbox.write("src/gva/extra/line\nbreak.py")
    result = run("--changed-since", "main")
    result.stdout.fnmatch_lines(["*unmapped: src/gva/extra/line*"])
    assert len(ran(result)) == 4


def test_spaces_and_unicode_map_correctly(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("src/gva/intel/dns über.py")
    assert ran(run("--changed-since", "main")) == {"tests/intel/test_dns.py", "tests/intel/test_shared.py"}


def test_malformed_affected_toml_fails_loudly(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("tests/affected.toml", "this is [not toml")
    result = run("--changed-since", "main")
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*affected.toml*"])
    assert ran(result) == set()


def test_missing_affected_toml_fails_loudly(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    (sandbox.path / "tests/affected.toml").unlink()
    result = run("--changed-since", "main")
    assert result.ret == 4


def test_changed_files_option_skips_git(pytester: pytest.Pytester, run: Callable[..., pytest.RunResult]) -> None:
    for name, text in BASE_FILES.items():
        target = pytester.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = run("--changed-files", "src/gva/intel/dns.py", "docs/guide.md")
    assert ran(result) == {"tests/intel/test_dns.py", "tests/intel/test_shared.py"}


def test_changed_files_option_with_nothing_relevant(
    pytester: pytest.Pytester, run: Callable[..., pytest.RunResult]
) -> None:
    for name, text in BASE_FILES.items():
        target = pytester.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    result = run("--changed-files", "README.md")
    assert result.ret == 0
    result.stdout.fnmatch_lines(["*No tests affected by changes since*"])


def test_deleted_test_file_only_exits_zero_with_message(
    sandbox: GitSandbox, run: Callable[..., pytest.RunResult]
) -> None:
    (sandbox.path / "tests/misc/test_misc.py").unlink()
    sandbox.commit_all("delete test")
    result = run("--changed-since", "main")
    assert result.ret == 0
    result.stdout.fnmatch_lines(["*Selected paths matched no tests since main*"])


def test_mapped_dir_without_tests_yet_exits_zero(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write(
        "tests/affected.toml", AFFECTED_TOML + '\n[[map]]\nsrc = "src/gva/report/**"\ntests = ["tests/report"]\n'
    )
    sandbox.commit_all("map")
    sandbox.write(
        "tests/affected.toml", AFFECTED_TOML + '\n[[map]]\nsrc = "src/gva/report/**"\ntests = ["tests/report"]\n'
    )
    result = run("--changed-files", "src/gva/report/html.py")
    assert result.ret == 0
    result.stdout.fnmatch_lines(["*Selected paths matched no tests*"])


def test_run_all_with_no_tests_keeps_exit_five(pytester: pytest.Pytester, run: Callable[..., pytest.RunResult]) -> None:
    (pytester.path / "tests").mkdir()
    (pytester.path / "tests/affected.toml").write_text(AFFECTED_TOML, encoding="utf-8")
    assert run("--changed-files", "pyproject.toml").ret == 5


def test_without_options_everything_runs(sandbox: GitSandbox, run: Callable[..., pytest.RunResult]) -> None:
    sandbox.write("docs/guide.md", "changed\n")
    result = run()
    assert len(ran(result)) == 4


class TestAffectedMap:
    @pytest.fixture
    def amap(self, tmp_path: Path) -> AffectedMap:
        path = tmp_path / "affected.toml"
        path.write_text(AFFECTED_TOML, encoding="utf-8")
        return AffectedMap.load(path)

    def test_selection_is_a_model(self, amap: AffectedMap) -> None:
        selection = amap.select(["src/gva/intel/x.py"])
        assert isinstance(selection, Selection)
        assert not selection.run_all
        assert selection.test_paths == ["tests/intel"]

    def test_empty_change_list_selects_nothing(self, amap: AffectedMap) -> None:
        selection = amap.select([])
        assert not selection.run_all
        assert selection.test_paths == []

    def test_full_suite_wins_over_mapping(self, amap: AffectedMap) -> None:
        selection = amap.select(["src/gva/intel/x.py", "pyproject.toml"])
        assert selection.run_all
        assert "pyproject.toml" in selection.reason

    def test_nested_paths_match_double_star(self, amap: AffectedMap) -> None:
        assert amap.select(["src/gva/core/a/b/c/d.py"]).run_all

    def test_prefix_lookalike_is_not_a_match(self, amap: AffectedMap) -> None:
        selection = amap.select(["src/gva/intelligence/x.py"])
        assert selection.run_all
        assert selection.reason == "unmapped: src/gva/intelligence/x.py"

    def test_regex_metacharacters_in_paths_are_literal(self, amap: AffectedMap) -> None:
        selection = amap.select(["src/gva/intel/(a)[b]+c.py", "README.md"])
        assert selection.test_paths == ["tests/intel"]

    def test_duplicates_collapse_and_order_is_stable(self, amap: AffectedMap) -> None:
        selection = amap.select(["src/gva/store/a.py", "src/gva/intel/a.py", "src/gva/store/b.py"])
        assert selection.test_paths == ["tests/store", "tests/intel/test_shared.py", "tests/intel"]

    def test_overlapping_entries_are_unioned(self, tmp_path: Path) -> None:
        path = tmp_path / "a.toml"
        path.write_text(
            '[[map]]\nsrc = "src/**"\ntests = ["tests/a"]\n[[map]]\nsrc = "src/gva/intel/**"\ntests = ["tests/b"]\n'
        )
        assert AffectedMap.load(path).select(["src/gva/intel/x.py"]).test_paths == ["tests/a", "tests/b"]

    def test_files_outside_src_and_tests_select_nothing(self, amap: AffectedMap) -> None:
        assert amap.select(["README.md", ".github/workflows/ci.yml", "docs/a/b.md", "CONTRIBUTING.md"]).test_paths == []

    def test_blank_path_is_ignored(self, amap: AffectedMap) -> None:
        assert amap.select([""]).test_paths == []

    def test_absurd_traversal_path_does_not_crash(self, amap: AffectedMap) -> None:
        selection = amap.select(["../../etc/passwd", "src/../src/gva/core/x.py"])
        assert isinstance(selection, Selection)
        assert selection.run_all  # "src/../..." starts with src/ and is not mapped, so it fails safe

    def test_huge_change_list(self, amap: AffectedMap) -> None:
        selection = amap.select([f"docs/file{i}.md" for i in range(50_000)])
        assert selection.test_paths == []

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "[full_suite]\nglobs = 'not-a-list'\n",
            "[full_suite]\nglobs = [1, 2]\n",
            "[[map]]\nsrc = 'a/**'\n",
            "[[map]]\nsrc = 'a/**'\ntests = 'tests/a'\n",
            "[[map]]\ntests = ['tests/a']\n",
            "[[map]]\nsrc = 'a/**'\ntests = []\n",
            "map = 3\n",
            "\x00\x01 binary",
        ],
    )
    def test_malformed_maps_are_rejected(self, tmp_path: Path, text: str) -> None:
        path = tmp_path / "affected.toml"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(AffectedMapError):
            AffectedMap.load(path)

    def test_missing_file_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(AffectedMapError):
            AffectedMap.load(tmp_path / "nope.toml")


class TestRealMap:
    """The shipped tests/affected.toml routes each foundation area to its own tests."""

    @pytest.fixture
    def amap(self) -> AffectedMap:
        return AffectedMap.load(Path(__file__).resolve().parents[1] / "affected.toml")

    @pytest.mark.parametrize(
        ("changed", "expected"),
        [
            ("src/gva/intel/dns.py", ["tests/intel"]),
            ("src/gva/data/ports.json", ["tests/intel", "tests/tools", "tests/ingest"]),
            ("src/gva/store/db.py", ["tests/store"]),
            ("src/gva/report/html.py", ["tests/report"]),
            ("src/gva/interfaces/cli/app.py", ["tests/interfaces"]),
        ],
    )
    def test_areas_map_to_their_tests(self, amap: AffectedMap, changed: str, expected: list[str]) -> None:
        assert amap.select([changed]).test_paths == expected

    @pytest.mark.parametrize(
        "changed",
        [
            "src/gva/core/pipeline.py",
            "src/gva/llm/agents.py",
            "src/gva/scope.py",
            "src/gva/settings.py",
            "src/gva/errors.py",
            "src/gva/__init__.py",
            "src/gva/__main__.py",
            "src/gva/py.typed",
            "pyproject.toml",
            "uv.lock",
            "pytest.ini",
            "conftest.py",
            ".python-version",
            "tests/conftest.py",
            "tests/fakes/llm.py",
            "tests/plugins/changed.py",
            "tests/affected.toml",
        ],
    )
    def test_shared_code_runs_everything(self, amap: AffectedMap, changed: str) -> None:
        assert amap.select([changed]).run_all


class TestChangedFiles:
    def test_lists_committed_staged_unstaged_and_untracked(self, sandbox: GitSandbox) -> None:
        sandbox.write("a_committed.py")
        sandbox.commit_all()
        sandbox.write("b_staged.py")
        sandbox.git("add", "b_staged.py")
        sandbox.write("docs/guide.md", "edited\n")
        sandbox.write("d_untracked.py")
        assert set(changed_files("main", sandbox.path)) == {
            "a_committed.py",
            "b_staged.py",
            "docs/guide.md",
            "d_untracked.py",
        }

    def test_git_failure_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ChangedFilesError):
            changed_files("main", tmp_path)

    def test_unknown_ref_raises(self, sandbox: GitSandbox) -> None:
        with pytest.raises(ChangedFilesError):
            changed_files("no-such-ref", sandbox.path)

    def test_hostile_ref_is_not_treated_as_an_option(self, sandbox: GitSandbox) -> None:
        with pytest.raises(ChangedFilesError):
            changed_files("--output=/tmp/pwned", sandbox.path)
