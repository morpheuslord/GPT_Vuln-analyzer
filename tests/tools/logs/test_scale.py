import random
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

from gva.tools.logs.collector import LogCollector
from gva.tools.logs.inputs import LogsInput


def scan(path: Path, **kw: object):
    return LogCollector(LogsInput(path=path, **kw), datetime.now(UTC)).run()  # type: ignore[arg-type]


def test_hundred_thousand_line_syslog_stays_bounded(tmp_path: Path) -> None:
    p = tmp_path / "big.log"
    lines = [
        f"Mar  3 10:{(i // 60) % 60:02d}:{i % 60:02d} h{i % 7} app[{i}]: request {i} served in {i % 90} ms"
        for i in range(100_000)
    ]
    lines += [f"Mar  3 11:00:{i:02d} h0 app[1]: distinct event number{'x' * i} happened" for i in range(50)]
    p.write_text("\n".join(lines) + "\n")
    start = time.monotonic()
    result = scan(p)
    assert time.monotonic() - start < 30
    assert len(result.templates) < 100
    assert sum(g["count"] for g in result.groups) == result.records == 100_050


def test_memory_stays_bounded_on_unique_lines(tmp_path: Path) -> None:
    rng = random.Random(7)
    p = tmp_path / "unique.log"
    words = [f"{rng.randrange(16**6):06x}z" for _ in range(2000)]
    p.write_text("".join(f"Mar  3 10:00:00 h app[1]: {' '.join(rng.sample(words, 8))}\n" for _ in range(30_000)))
    tracemalloc.start()
    result = scan(p)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 300 * 1024 * 1024
    assert len(result.templates) <= 5001
