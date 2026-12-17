"""Optional Batfish adapter for vendor configs (Cisco, Juniper, ...) that GVA does not parse itself.

Batfish does the vendor parsing and the reachability maths; this adapter only asks it for
unreachable filter lines and turns the answer into the same ``Anomaly`` objects the built-in
analyser produces. It needs ``pybatfish`` and a running Batfish service.
"""

from __future__ import annotations

import importlib.util
import re
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from gva.errors import ToolUnavailable
from gva.tools.config_audit.anomalies import Anomaly

INSTALL_HINT = "pip install pybatfish, and start a Batfish service (docker run -p 9996:9996 batfish/allinone)"


MAX_LINE_TEXT = 500
REASON = re.compile(r"[A-Z_]{1,40}")


class BatfishResult(BaseModel):
    """Anomalies from Batfish. Rules are named ``bf<row>.<n>``; ``lines`` maps each name to its config text.

    The config text is attacker-influenced, so it stays out of rule IDs, titles and details and
    only reaches a model as a quarantined span.
    """

    anomalies: list[Anomaly] = []
    lines: dict[str, str] = {}
    warnings: list[str] = []


class BatfishAdapter:
    """Runs Batfish's ``filterLineReachability`` question over a set of config files."""

    def __init__(self, host: str | None = None, session_factory: Callable[[], Any] | None = None) -> None:
        self.host = host or "localhost"
        self._session_factory = session_factory

    @staticmethod
    def available() -> bool:
        """True when ``pybatfish`` can be imported."""
        try:
            return importlib.util.find_spec("pybatfish") is not None
        except (ImportError, ValueError):
            return False

    def _session(self) -> Any:
        if self._session_factory is not None:
            return self._session_factory()
        if not self.available():
            raise ToolUnavailable("pybatfish is not installed", INSTALL_HINT)
        try:
            from pybatfish.client.session import Session  # type: ignore[import-not-found]

            return Session(host=self.host)
        except Exception as exc:  # connecting happens in the constructor; report it like any service failure
            message = f"Could not reach Batfish at {self.host}: {type(exc).__name__}"
            raise ToolUnavailable(message, INSTALL_HINT) from exc

    def analyse(self, configs: Mapping[str, str]) -> BatfishResult:
        """``configs`` maps a file name to its text. Files are written to a throwaway snapshot folder."""
        session = self._session()
        with tempfile.TemporaryDirectory(prefix="gva-batfish-") as tmp:
            config_dir = Path(tmp) / "configs"
            config_dir.mkdir()
            for n, (name, text) in enumerate(configs.items(), start=1):
                # Only the base name is kept, numbered so two files called "router.cfg" cannot collide.
                base = Path(name).name
                safe = base if base not in ("", ".", "..") else "config"
                (config_dir / f"{n:03d}-{safe}").write_text(text, encoding="utf-8", errors="replace")
            try:
                session.set_network("gva")
                session.init_snapshot(tmp, name="gva", overwrite=True)
                frame = session.q.filterLineReachability().answer().frame()
                rows = frame.to_dict("records") if hasattr(frame, "to_dict") else list(frame)
            except Exception as exc:  # the service or the library failed; say so without a traceback
                message = f"Batfish could not analyse the configs: {type(exc).__name__}: {exc}"
                raise ToolUnavailable(message, INSTALL_HINT) from exc
        return self._convert(rows)

    @staticmethod
    def _convert(rows: list[Any]) -> BatfishResult:
        result = BatfishResult()
        for n, row in enumerate(rows, start=1):
            if not isinstance(row, dict) or not row.get("Unreachable_Line"):
                result.warnings.append(f"Batfish row {n} skipped: no Unreachable_Line")
                continue
            blocking = row.get("Blocking_Lines") or []
            if not isinstance(blocking, list | tuple):
                blocking = [blocking]
            texts = [str(row["Unreachable_Line"]), *(str(b) for b in blocking)]
            ids = [f"bf{n}.{k}" for k in range(len(texts))]
            result.lines.update((i, t[:MAX_LINE_TEXT]) for i, t in zip(ids, texts, strict=True))
            kind = "shadowing" if row.get("Different_Action") else "redundancy"
            reason = str(row.get("Reason") or "")
            why = f" ({reason})" if REASON.fullmatch(reason) else ""
            result.anomalies.append(
                Anomaly(
                    kind=kind,
                    rule_ids=ids,
                    detail=f"Batfish reports line {ids[0]} as unreachable, blocked by {len(ids) - 1} line(s){why}.",
                    multi_rule=len(ids) > 2,
                )
            )
        return result
