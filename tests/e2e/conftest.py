"""Shared fixtures for the end-to-end tests.

Every test drives the real ``gva`` command in a child process (``python -m gva``), with models
off, a throwaway data directory and only loopback targets. Live targets come from
``tests/e2e/targets.py``; data files are written at runtime by ``tests/e2e/datagen.py``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.e2e.targets import LOOPBACK, TlsTarget, WebTarget, make_self_signed

# A progress line as the CLI prints it on stderr: "[    1.2s] ...".
PROGRESS_LINE = re.compile(r"^\[\s*\d+\.\ds\] ", re.MULTILINE)
# How the CLI reports a crash it caught: "unexpected KeyError: ...".
UNEXPECTED = re.compile(r"\bunexpected [A-Za-z_][A-Za-z0-9_]*: ")
REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / "integrations" / "workflows"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Everything in this folder carries the ``e2e`` marker."""
    here = Path(__file__).parent
    for item in items:
        if here in Path(str(item.fspath)).parents:
            item.add_marker(pytest.mark.e2e)


def require_binary(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        pytest.skip(f"{name} is not installed")
    return path


def require_module(name: str) -> None:
    pytest.importorskip(name, reason=f"the {name} extra is not installed")


@dataclass
class Result:
    """What one ``gva`` command did."""

    args: list[str]
    code: int
    stdout: str
    stderr: str

    def assert_clean(self, *codes: int) -> Result:
        """Exit code in ``codes`` (default 0), no traceback anywhere, no progress line on stdout."""
        allowed = codes or (0,)
        assert self.code in allowed, f"gva {' '.join(self.args)} exited {self.code}\n{self.stderr[-3000:]}"
        for stream in (self.stdout, self.stderr):
            assert "Traceback (most recent call last)" not in stream, stream[-3000:]
            assert not UNEXPECTED.search(stream), stream[-3000:]
        assert not PROGRESS_LINE.search(self.stdout), f"progress leaked onto stdout:\n{self.stdout[:2000]}"
        return self

    def report(self, out_dir: Path, suffix: str) -> Path:
        """The one report file with this suffix that the run wrote."""
        found = sorted(out_dir.glob(f"gva-*{suffix}"))
        assert found, f"no *{suffix} report in {out_dir}; stdout:\n{self.stdout}"
        return found[-1]


class Gva:
    """Runs ``python -m gva`` with a hermetic environment rooted in one temporary folder."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.data = root / "gva-data"
        self.data.mkdir(parents=True, exist_ok=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GVA_")}
        env.update(
            GVA_DATA_DIR=str(self.data),
            NO_COLOR="1",
            COLUMNS="200",
            PYTHONIOENCODING="utf-8",
            # Loopback targets must never go through a proxy.
            NO_PROXY="127.0.0.1,localhost",
            no_proxy="127.0.0.1,localhost",
        )
        for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "BARD_API_KEY"):
            env.pop(key, None)
        self.env = env

    def __call__(self, *args: str, timeout: float = 120, env: dict[str, str] | None = None) -> Result:
        argv = [sys.executable, "-m", "gva", *args]
        proc = subprocess.run(  # noqa: S603 - argv is built here, never from target data
            argv,
            cwd=self.root,
            env={**self.env, **(env or {})},
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return Result(list(args), proc.returncode, proc.stdout, proc.stderr)

    def popen(self, *args: str) -> subprocess.Popen[str]:
        return subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "gva", *args],
            cwd=self.root,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )


@pytest.fixture
def gva(tmp_path: Path) -> Gva:
    return Gva(tmp_path)


@pytest.fixture(scope="session")
def web() -> Iterator[WebTarget]:
    with WebTarget() as target:
        yield target


@pytest.fixture(scope="session")
def tls(tmp_path_factory: pytest.TempPathFactory) -> Iterator[TlsTarget]:
    cert, key = make_self_signed(tmp_path_factory.mktemp("tls"))
    with TlsTarget(cert, key) as target:
        yield target


@pytest.fixture
def loopback_scope(tmp_path: Path) -> Path:
    """A scope file that admits 127.0.0.1 and nothing else."""
    path = tmp_path / "lab-scope.yaml"
    path.write_text(
        f'allow:\n  cidrs: ["{LOOPBACK}/32"]\nsafety:\n  allow_intrusive: false\n'
        "limits:\n  requests_per_second: 50\n  max_hosts: 1\n",
        encoding="utf-8",
    )
    return path


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def check_json_report(path: Path, tool: str | None = None) -> dict[str, Any]:
    """The JSON report parses and has the documented top-level shape."""
    report = load_json(path)
    assert report["schema"] == "gva.report/1"
    assert {"run", "findings", "hypotheses", "diff", "errors"} <= set(report)
    assert {"new", "unchanged", "resolved"} <= set(report["diff"])
    if tool is not None:
        assert report["run"]["name"] == tool
    for finding in report["findings"]:
        assert {"fingerprint", "tool", "subject", "title", "severity", "state"} <= set(finding)
    return report


def titles(report: dict[str, Any]) -> list[str]:
    return [f["title"] for f in report["findings"]]
