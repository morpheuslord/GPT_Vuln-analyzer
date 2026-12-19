"""Small statistics helpers. Undefined results are None, never 0 or NaN."""

import math
import statistics
from collections.abc import Sequence

from pydantic import BaseModel


class RateStat(BaseModel):
    """A mean over trials with a 95% interval (normal approximation); the interval needs two or more trials."""

    mean: float
    low: float | None
    high: float | None
    n: int


def rate_stat(values: Sequence[float]) -> RateStat | None:
    if not values:
        return None
    average = statistics.fmean(values)
    if len(values) < 2:
        return RateStat(mean=average, low=None, high=None, n=len(values))
    half = 1.96 * statistics.stdev(values) / math.sqrt(len(values))
    return RateStat(mean=average, low=average - half, high=average + half, n=len(values))


def ratio(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


def mean(values: Sequence[float]) -> float | None:
    return statistics.fmean(values) if values else None


def expected_calibration_error(pairs: Sequence[tuple[float, bool]], bins: int = 10) -> float | None:
    """Average gap between stated confidence and how often claims were right, weighted by bin size."""
    if not pairs:
        return None
    buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bins)]
    for confidence, correct in pairs:
        buckets[min(bins - 1, int(max(0.0, confidence) * bins))].append((confidence, correct))
    total = len(pairs)
    return sum(
        len(b) / total * abs(sum(c for _, c in b) / len(b) - sum(p for p, _ in b) / len(b)) for b in buckets if b
    )
