"""Live progress from the tls tool: phases, handshakes counted per protocol and suite, testssl.sh runs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from gva.tools.tls.builtin import HANDSHAKE_VERSIONS, HELLO_VERSIONS, LEGACY_SUITES
from gva.tools.tls.models import TlsInput
from gva.tools.tls.profiles import ProfileCatalog
from gva.tools.tls.tool import TlsTool
from tests.tools.progress_recorder import ProgressRecorder
from tests.tools.tls.conftest import TlsServer
from tests.tools.tls.test_tool import ctx, fake_testssl

VERSIONS = [*(name for name, _ in HANDSHAKE_VERSIONS), *HELLO_VERSIONS]


def recorded_ctx() -> tuple[Any, ProgressRecorder]:
    context = ctx()
    recorder = ProgressRecorder()
    context.progress = recorder.reporter
    return context, recorder


def suite_count(profile: str = "intermediate") -> int:
    return len(dict.fromkeys((*ProfileCatalog.get(profile).tls12_ciphers, *LEGACY_SUITES)))


async def test_builtin_engine_reports_each_phase_and_handshake(server_factory: Any) -> None:
    server: TlsServer = server_factory()
    target = f"localhost:{server.port}"
    context, recorder = recorded_ctx()
    await TlsTool().collect(TlsInput(target=target, engine="builtin", timeout=3), context)

    stages = recorder.stages()
    assert stages[0] == "tls: resolving localhost"
    for expected in (
        f"tls: testing {len(VERSIONS)} protocol versions on {target}",
        f"tls: verifying the certificate chain of {target}",
        f"tls: testing {suite_count()} TLS 1.2 cipher suites",
        f"tls: checking HSTS on {target}",
    ):
        assert expected in stages
    assert stages[-1].startswith(f"tls: {target} scanned with builtin, offers ") and "TLSv1.2" in stages[-1]

    protocols = recorder.final("TLS protocols")
    assert protocols["total"] == protocols["current"] == len(VERSIONS) and protocols["unit"] == "handshakes"
    assert recorder.items("TLS protocols") == [f"{name} on {target}" for name in VERSIONS]
    suites = recorder.final("TLS 1.2 suites")
    assert suites["total"] == suites["current"] == suite_count()
    assert "ECDHE-RSA-AES128-GCM-SHA256" in recorder.items("TLS 1.2 suites")


async def test_unreachable_port_warns_per_protocol() -> None:
    context, recorder = recorded_ctx()
    await TlsTool().collect(TlsInput(target="localhost:1", engine="builtin", timeout=1), context)
    warnings = recorder.warnings()
    assert sum("failed to connect" in w for w in warnings) == len(VERSIONS)
    assert "tls: nothing could be negotiated with localhost:1" in warnings
    assert recorder.final("TLS protocols")["current"] == len(VERSIONS)
    assert "TLS 1.2 suites" not in recorder.tasks()


async def test_testssl_run_is_a_stage_and_a_task(tmp_path: Path) -> None:
    context, recorder = recorded_ctx()
    inputs = TlsInput(target="example.com", testssl_path=fake_testssl(tmp_path))
    await TlsTool().collect(inputs, context)
    assert f"tls: running testssl.sh on example.com:443 (up to {inputs.testssl_timeout}s)" in recorder.stages()
    final = recorder.final("testssl.sh")
    assert final["total"] == final["current"] == 1
    assert recorder.items("testssl.sh") == ["example.com:443"]
    assert "TLS protocols" not in recorder.tasks()


async def test_testssl_failure_is_warned_then_builtin_reports(server_factory: Any, tmp_path: Path) -> None:
    server: TlsServer = server_factory()
    context, recorder = recorded_ctx()
    broken = fake_testssl(tmp_path, fixture="", exit_code=3)
    await TlsTool().collect(TlsInput(target=f"localhost:{server.port}", testssl_path=broken, timeout=3), context)
    assert any(w.startswith("tls: testssl.sh failed (") for w in recorder.warnings())
    stopped = [e for e in recorder.events if e.kind == "progress" and e.data["task"] == "testssl.sh"][-1]
    assert stopped.data["done"] and stopped.data["current"] == 0 and stopped.message == "stopped"
    assert recorder.final("TLS protocols")["total"] == len(VERSIONS)
