"""Small helpers that turn counts, sizes and times into the plain words a ``Coverage`` record holds.

Tools that read local files (api, hashes, jwt, logs, pcap, config, score, correlate) use these so
every "what was analysed" line reads the same way: ``1,204`` not ``1204``, ``3.4 KB`` not bytes,
UTC times to the second. ``sample_line`` makes a short, single-line, redacted copy of untrusted
input text for the coverage sample; it is shown to people only and never sent to a model.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime

from gva.core.evidence import COVERAGE_TEXT_LIMIT, CoverageItem
from gva.ingest.redact import SecretMasker

SAMPLE_CHARS = 160
_SPACE = re.compile(r"\s+")
_MASKER = SecretMasker()
# key=value secrets the ingest masker does not name (cookies, session ids, passphrases).
_EXTRA_SECRET = re.compile(
    r"(?i)\b(passphrase|session[_-]?id|sessid|cookie|set-cookie|credentials?|private[_-]?key|auth)"
    r"([\"']?[ \t]{0,8}[=:][ \t]{0,8})(\"[^\"]{0,512}\"|'[^']{0,512}'|[^\s,;&\"']{1,512})"
)
_URL_PASSWORD = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,256}:)([^/\s@]{1,256})(?=@)")
# Anything shaped like a token or a digest, even when cut short: a JWT start, a long hex run.
_TOKENISH = re.compile(r"\beyJ[A-Za-z0-9_.-]{4,8192}|\b[A-Fa-f0-9]{32,1024}\b")


def count(n: int) -> str:
    """``12,345``."""
    return f"{n:,}"


def size(n: int) -> str:
    """Bytes in the largest unit that keeps the number readable: ``512 B``, ``3.4 KB``, ``12.3 MB``."""
    value = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"  # pragma: no cover - the loop always returns


def plural(n: int, word: str, many: str | None = None) -> str:
    """``1 file``, ``3 files``."""
    return f"{count(n)} {word if n == 1 else (many or word + 's')}"


def when(ts: float | None) -> str | None:
    """A Unix time as ``2026-12-18 08:00:00 UTC``; None for a missing or impossible time."""
    if ts is None or ts <= 0:
        return None
    try:
        return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def time_range(first: float | None, last: float | None) -> str | None:
    """``2026-12-17 08:00:00 to 2026-12-18 08:00:00 UTC`` (one time when both ends are equal)."""
    start, end = when(first), when(last)
    if start is None or end is None:
        return start or end
    if start == end:
        return start if first == last else f"{start} (under a second)"
    return f"{start.removesuffix(' UTC')} to {end}"


def mix(counts: Mapping[str, int], limit: int = 8) -> str:
    """``tcp (120), udp (14), icmp (2)``: largest first, the rest summed up as ``+N more``."""
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    shown = ", ".join(f"{safe_label(name)} ({count(n)})" for name, n in ranked[:limit])
    rest = len(ranked) - limit
    return f"{shown}, +{rest} more" if rest > 0 else shown or "none"


def names(values: Iterable[str], limit: int = 8) -> str:
    """A short, comma-separated list of names with ``+N more`` when it is long."""
    items = [safe_label(v) for v in values]
    shown = ", ".join(items[:limit])
    rest = len(items) - limit
    return f"{shown}, +{rest} more" if rest > 0 else shown or "none"


def safe_label(text: str, limit: int = 60) -> str:
    """A name from the input (file, format, protocol) made single-line and short."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in str(text)[: limit * 2])
    cleaned = _SPACE.sub(" ", cleaned).strip()
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def sample_line(text: str, limit: int = SAMPLE_CHARS) -> str:
    """Untrusted input text made safe to show: secrets masked, control characters gone, one short line."""
    masked = _MASKER.mask_text(str(text)[: limit * 8])
    masked = _EXTRA_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}REDACTED", masked)
    masked = _URL_PASSWORD.sub(lambda m: f"{m.group(1)}REDACTED", masked)
    masked = _TOKENISH.sub("REDACTED", masked)
    return safe_label(masked, limit)


def item(label: str, value: object) -> CoverageItem:
    """One coverage line, with its value cut to the model's limit."""
    return CoverageItem(label=label[:80], value=str(value)[:COVERAGE_TEXT_LIMIT])
