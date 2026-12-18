"""Coverage: what a tls run says it probed and read, against a real local TLS server."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gva.tools.tls.models import TlsInput
from gva.tools.tls.tool import TlsTool
from tests.tools.tls.test_tool import ctx, fake_testssl


def values(report: Any) -> dict[str, str]:
    return {i.label: i.value for i in report.coverage.items}


@pytest.fixture
def no_testssl(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    monkeypatch.delenv("GVA_TESTSSL", raising=False)


async def test_builtin_probe_coverage(server_factory: Any, no_testssl: None) -> None:
    server = server_factory()
    tool = TlsTool()
    raw = await tool.collect(TlsInput(target=f"localhost:{server.port}", timeout=3), ctx())  # type: ignore[arg-type]
    report = tool.analyse(raw)
    cov = report.coverage
    got = values(report)
    assert got["endpoint probed"] == f"localhost:{server.port} (127.0.0.1)"
    assert got["engine"].startswith("built-in prober (") and got["profile compared"] == "intermediate"
    assert got["protocols tested"].startswith("offered TLSv1.2, TLSv1.3")
    assert got["HSTS"] == "read, header absent or max-age 0"
    assert got["cipher suites accepted"].split()[0] != "0"
    assert got["certificate"].startswith("subject ") and ", expires " in got["certificate"]
    assert cov.empty_reason is None
    assert cov.sample and cov.sample[0].startswith("certificate CN=")
    assert any(line.startswith("TLSv1.3 ") for line in cov.sample)
    assert cov.summary.startswith(f"Probed localhost:{server.port} (127.0.0.1) with the built-in prober")


async def test_no_handshake_sets_empty_reason(server_factory: Any, no_testssl: None) -> None:
    server = server_factory("close")
    tool = TlsTool()
    raw = await tool.collect(TlsInput(target=f"localhost:{server.port}", timeout=2), ctx())  # type: ignore[arg-type]
    cov = tool.analyse(raw).coverage
    assert cov.empty_reason is not None and cov.empty_reason.startswith("No TLS handshake succeeded with localhost")
    assert {i.label: i.value for i in cov.items}["certificate"] == "not read"


async def test_testssl_coverage(tmp_path: Path) -> None:
    tool = TlsTool()
    raw = await tool.collect(TlsInput(target="example.com", testssl_path=fake_testssl(tmp_path)), ctx())  # type: ignore[arg-type]
    report = tool.analyse(raw)
    got = values(report)
    assert got["engine"].startswith("testssl.sh")
    assert got["endpoint probed"] == "example.com:443 (93.184.216.34)"
    assert "named vulnerability checks" in got
