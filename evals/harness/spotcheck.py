"""Picks which results a human should look at."""

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from pydantic import BaseModel


class SpotCheckItem(BaseModel):
    case_key: str
    reason: str  # "disagreement", "judge_failed" or "sample"
    judge_passed: bool | None = None
    code_ok: bool | None = None


class SpotCheckSampler:
    """Deterministic: the same results and seed always give the same queue."""

    def __init__(self, rate: float = 0.1, seed: str = "gva") -> None:
        self.rate = max(0.0, min(1.0, rate))
        self.seed = seed

    @staticmethod
    def code_ok(values: Mapping[str, object]) -> bool | None:
        flags = [v for k, v in values.items() if k.endswith("_ok") and isinstance(v, bool)]
        return all(flags) if flags else None

    def _sampled(self, key: str) -> bool:
        digest = hashlib.sha256(f"{self.seed}|{key}".encode()).digest()
        return int.from_bytes(digest[:4], "big") / 2**32 < self.rate

    def select(self, rows: Iterable[tuple[str, Mapping[str, object]]]) -> list[SpotCheckItem]:
        queue: list[SpotCheckItem] = []
        for key, values in rows:
            if "needs_human_spot_check" not in values:
                continue  # no judge verdict on this case
            passed = values.get("judge_passed")
            passed = passed if isinstance(passed, bool) else None
            ok = self.code_ok(values)
            if values.get("judge_failed"):
                reason = "judge_failed"
            elif passed is not None and ok is not None and passed != ok:
                reason = "disagreement"
            elif self._sampled(key):
                reason = "sample"
            else:
                continue
            queue.append(SpotCheckItem(case_key=key, reason=reason, judge_passed=passed, code_ok=ok))
        return queue

    @staticmethod
    def write(items: list[SpotCheckItem], path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(i.model_dump()) + "\n" for i in items), encoding="utf-8")
