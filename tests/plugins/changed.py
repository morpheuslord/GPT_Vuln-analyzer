"""Run only the tests affected by a git diff, falling back to the full suite when in doubt.

Options:
    --changed-since REF      compare the work tree with REF (merge-base style, like a pull request)
    --changed-files PATH...  use this list of changed files instead of asking git

This module deliberately imports nothing from the `gva` package, so it keeps working
when the package itself is broken.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, Field

DEFAULT_MAP = Path("tests") / "affected.toml"


class AffectedMapError(Exception):
    """The affected map is missing or malformed."""


class ChangedFilesError(Exception):
    """Git could not tell us what changed (no repo, unknown ref, shallow clone)."""


class Selection(BaseModel):
    """Which tests to run for a set of changed files."""

    run_all: bool
    reason: str
    test_paths: list[str] = Field(default_factory=list)


class Glob:
    """A path pattern where `**` crosses folders, `*` and `?` stay inside one folder."""

    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self._regex = re.compile(self._translate(pattern))

    @staticmethod
    def _translate(pattern: str) -> str:
        parts: list[str] = []
        index = 0
        while index < len(pattern):
            if pattern.startswith("**", index):
                parts.append(".*")
                index += 2
                continue
            char = pattern[index]
            parts.append("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char))
            index += 1
        return "".join(parts)

    def matches(self, path: str) -> bool:
        return self._regex.fullmatch(path) is not None


class AffectedMap:
    """Maps changed files to the tests that cover them, as written in tests/affected.toml."""

    def __init__(self, full_suite: Sequence[str], mappings: Sequence[tuple[str, Sequence[str]]]) -> None:
        self._full_suite = [Glob(pattern) for pattern in full_suite]
        self._mappings = [(Glob(src), list(tests)) for src, tests in mappings]

    @classmethod
    def load(cls, path: Path) -> AffectedMap:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise AffectedMapError(f"cannot read {path}: {exc}") from exc
        full_suite = cls._string_list(data.get("full_suite", {}).get("globs", []), "full_suite.globs", path)
        raw_maps = data.get("map", [])
        if not isinstance(raw_maps, list) or not (full_suite or raw_maps):
            raise AffectedMapError(f"{path} needs a [full_suite] table and/or [[map]] entries")
        mappings = []
        for entry in raw_maps:
            src = entry.get("src") if isinstance(entry, dict) else None
            if not isinstance(src, str):
                raise AffectedMapError(f"{path}: every [[map]] entry needs a string 'src'")
            tests = cls._string_list(entry.get("tests"), f"[[map]] {src} tests", path)
            if not tests:
                raise AffectedMapError(f"{path}: [[map]] {src} lists no tests")
            mappings.append((src, tests))
        return cls(full_suite, mappings)

    @staticmethod
    def _string_list(value: Any, label: str, path: Path) -> list[str]:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise AffectedMapError(f"{path}: {label} must be a list of strings")
        return value

    def select(self, changed: Sequence[str]) -> Selection:
        """Decide what to run; the full suite wins over any narrower choice."""
        chosen: list[str] = []
        for path in filter(None, changed):
            if any(glob.matches(path) for glob in self._full_suite):
                return Selection(run_all=True, reason=f"full suite: {path} is shared code")
            if path.startswith("tests/"):
                self._add(chosen, [self._test_target(path)])
            elif path.startswith("src/"):
                matches = [tests for glob, tests in self._mappings if glob.matches(path)]
                if not matches:
                    return Selection(run_all=True, reason=f"unmapped: {path}")
                for tests in matches:
                    self._add(chosen, tests)
        return Selection(run_all=False, reason=f"{len(chosen)} affected test path(s)", test_paths=chosen)

    @staticmethod
    def _test_target(path: str) -> str:
        """A changed test module selects itself; helper or data files select their whole area (tests/<area>)."""
        parts = path.split("/")
        name = parts[-1]
        if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
            return path
        return "/".join(parts[:2]) if len(parts) > 2 else "tests"

    @staticmethod
    def _add(chosen: list[str], tests: Sequence[str]) -> None:
        chosen.extend(test for test in tests if test not in chosen)


def changed_files(ref: str, repo: Path) -> list[str]:
    """Files changed since `ref`: commits, staged and unstaged edits, and untracked files.

    Renames are reported as a delete plus an add so both paths count.
    """
    if not ref or ref.startswith("-"):
        raise ChangedFilesError(f"refusing odd git ref {ref!r}")
    commands = [
        ["diff", "--name-only", "-z", "--no-renames", "--relative", "--diff-filter=ACMRD", f"{ref}...HEAD"],
        ["diff", "--name-only", "-z", "--no-renames", "--relative", "HEAD"],
        ["ls-files", "--others", "--exclude-standard", "-z"],
    ]
    found: dict[str, None] = {}
    for command in commands:
        for name in _git(repo, command).split("\0"):
            if name:
                found[name] = None
    return list(found)


def _git(repo: Path, args: list[str]) -> str:
    try:
        done = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise ChangedFilesError(f"git {args[0]} failed: {detail.strip()}") from exc
    return done.stdout


class ChangedPlugin:
    """Applies a Selection to the collected tests and reports it."""

    def __init__(self, selection: Selection, label: str) -> None:
        self.selection = selection
        self.label = label
        self.nothing_selected = not selection.run_all and not selection.test_paths
        self.matched_no_tests = False

    def pytest_report_header(self) -> str:
        return f"affected tests: {self.selection.reason}"

    def pytest_collection_modifyitems(self, config: pytest.Config, items: list[pytest.Item]) -> None:
        if self.selection.run_all:
            return
        roots = [(config.rootpath / path).resolve() for path in self.selection.test_paths]
        kept, dropped = [], []
        for item in items:
            path = Path(str(item.path)).resolve()
            hit = any(path == root or root in path.parents for root in roots)
            (kept if hit else dropped).append(item)
        if dropped:
            config.hook.pytest_deselected(items=dropped)
            items[:] = kept

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if self.selection.run_all or exitstatus != pytest.ExitCode.NO_TESTS_COLLECTED:
            return
        # A narrowed selection that finds nothing (deleted tests, a test folder not created yet) is not a failure.
        self.matched_no_tests = not self.nothing_selected
        session.exitstatus = pytest.ExitCode.OK

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        if self.nothing_selected:
            terminalreporter.write_line(f"No tests affected by changes since {self.label}")
        elif self.matched_no_tests:
            terminalreporter.write_line(f"Selected paths matched no tests since {self.label}")


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("changed", "run only tests affected by a diff")
    group.addoption("--changed-since", metavar="REF", default=None, help="select tests affected since git REF")
    group.addoption("--changed-files", nargs="+", metavar="PATH", default=None, help="select tests for these files")
    group.addoption("--affected-map", metavar="PATH", default=None, help="affected map (default tests/affected.toml)")


def pytest_configure(config: pytest.Config) -> None:
    since = config.getoption("changed_since")
    given = config.getoption("changed_files")
    if since is None and given is None:
        return
    map_path = Path(config.getoption("affected_map") or config.rootpath / DEFAULT_MAP)
    try:
        affected = AffectedMap.load(map_path)
    except AffectedMapError as exc:
        raise pytest.UsageError(str(exc)) from exc
    label = since or "the given files"
    try:
        changed = list(given) if given is not None else changed_files(since, config.rootpath)
        selection = affected.select(changed)
    except ChangedFilesError as exc:
        selection = Selection(run_all=True, reason=f"full suite: could not read the diff since {since} ({exc})")
    config.pluginmanager.register(ChangedPlugin(selection, label), "changed-selection")
