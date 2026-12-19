"""The pcap tool without its optional extra: a clear ``ToolUnavailable``, never a crash.

Nothing here needs Scapy, so these run whether or not the ``pcap`` extra is installed.
"""

import builtins
import importlib
from pathlib import Path

import pytest

from gva.core.tool import ToolRegistry
from gva.errors import ToolUnavailable
from gva.tools.pcap.capture import CaptureReader
from gva.tools.pcap.inputs import PcapInput
from gva.tools.pcap.tool import PcapTool


def hide_scapy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every ``import scapy...`` fail and every lookup of the module come back empty."""
    real = builtins.__import__

    def fake(name: str, *a: object, **k: object):
        if name == "scapy" or name.startswith("scapy."):
            raise ImportError(f"No module named {name!r}")
        return real(name, *a, **k)

    real_import_module = importlib.import_module

    def fake_import_module(name: str, *a: object, **k: object):
        if name == "scapy" or name.startswith("scapy."):
            raise ImportError(f"No module named {name!r}")
        return real_import_module(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    monkeypatch.setattr(importlib, "import_module", fake_import_module)
    monkeypatch.setattr(PcapTool, "_module_present", staticmethod(lambda module: module != "scapy"))


def test_package_and_tool_import_without_scapy() -> None:
    # The tool module itself must import cleanly: Scapy is only loaded when a capture is read.
    assert PcapTool.spec.extra == "pcap" and PcapTool.spec.required_modules == ("scapy",)


def test_check_available_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    hide_scapy(monkeypatch)
    with pytest.raises(ToolUnavailable) as exc:
        PcapTool().check_available()
    assert exc.value.install_hint == "pip install 'gva-analyzer[pcap]'"
    assert "scapy" in str(exc.value)


def test_registry_status_reports_missing_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    hide_scapy(monkeypatch)
    reg = ToolRegistry()
    reg.register(PcapTool)
    assert "[pcap]" in reg.status()["pcap"]


def test_reader_without_scapy_raises_tool_unavailable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    hide_scapy(monkeypatch)
    with pytest.raises(ToolUnavailable) as exc:
        CaptureReader(PcapInput(path=tmp_path / "x.pcap"))
    assert "[pcap]" in (exc.value.install_hint or "")


def test_reader_survives_scapy_failing_to_load(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = importlib.import_module

    def broken(name: str, *a: object, **k: object):
        if name == "scapy.all":
            raise OSError("no route table")
        return real(name, *a, **k)

    monkeypatch.setattr(importlib, "import_module", broken)
    with pytest.raises(ToolUnavailable):
        CaptureReader(PcapInput(path=tmp_path / "x.pcap"))
