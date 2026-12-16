"""Header-space algebra used by the firewall analyser.

A packet class is a ``Box``: one ``IntervalSet`` per header dimension. First-match
firewall semantics then become plain set arithmetic, which is what lets the analyser
find anomalies that involve more than two rules without a BDD library.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

DIMENSIONS = ("src", "dst", "proto", "sport", "dport", "iif", "oif", "state")

# Inclusive universe of every dimension. IPs are 128-bit (IPv4 sits in ::ffff:0:0/96).
UNIVERSE: dict[str, tuple[int, int]] = {
    "src": (0, 2**128 - 1),
    "dst": (0, 2**128 - 1),
    "proto": (0, 255),
    "sport": (0, 65535),
    "dport": (0, 65535),
    "iif": (0, 2**31 - 1),
    "oif": (0, 2**31 - 1),
    "state": (0, 2**31 - 1),
}


@dataclass(frozen=True)
class IntervalSet:
    """An immutable set of integers stored as sorted, disjoint, non-adjacent closed ranges."""

    ranges: tuple[tuple[int, int], ...] = ()

    @classmethod
    def of(cls, *ranges: tuple[int, int]) -> IntervalSet:
        """Build a set from ranges, merging overlaps. A reversed range is a ``ValueError``."""
        for lo, hi in ranges:
            if lo > hi:
                raise ValueError(f"inverted range {lo}-{hi}")
        merged: list[tuple[int, int]] = []
        for lo, hi in sorted(ranges):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        return cls(tuple(merged))

    @classmethod
    def full(cls, universe: tuple[int, int]) -> IntervalSet:
        return cls.of(universe)

    @property
    def is_empty(self) -> bool:
        return not self.ranges

    def union(self, other: IntervalSet) -> IntervalSet:
        return IntervalSet.of(*self.ranges, *other.ranges)

    def intersect(self, other: IntervalSet) -> IntervalSet:
        out: list[tuple[int, int]] = []
        i = j = 0
        while i < len(self.ranges) and j < len(other.ranges):
            lo = max(self.ranges[i][0], other.ranges[j][0])
            hi = min(self.ranges[i][1], other.ranges[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if self.ranges[i][1] < other.ranges[j][1]:
                i += 1
            else:
                j += 1
        return IntervalSet(tuple(out))

    def complement(self, universe: tuple[int, int]) -> IntervalSet:
        out: list[tuple[int, int]] = []
        cursor = universe[0]
        for lo, hi in self.ranges:
            if lo > cursor:
                out.append((cursor, min(lo - 1, universe[1])))
            cursor = max(cursor, hi + 1)
        if cursor <= universe[1]:
            out.append((cursor, universe[1]))
        return IntervalSet(tuple(out))

    def subtract(self, other: IntervalSet) -> IntervalSet:
        if other.is_empty or self.is_empty:
            return self
        span = (self.ranges[0][0], self.ranges[-1][1])
        return self.intersect(other.complement(span))

    def subset_of(self, other: IntervalSet) -> bool:
        return self.subtract(other).is_empty


@dataclass(frozen=True)
class Box:
    """A hyper-rectangle of packets: one ``IntervalSet`` per dimension in ``DIMENSIONS``."""

    sets: tuple[IntervalSet, ...]

    @classmethod
    def universe(cls) -> Box:
        return cls(tuple(IntervalSet.full(UNIVERSE[d]) for d in DIMENSIONS))

    @classmethod
    def with_dims(cls, **dims: IntervalSet) -> Box:
        """The universe narrowed on the named dimensions."""
        unknown = set(dims) - set(DIMENSIONS)
        if unknown:
            raise ValueError(f"unknown dimensions: {sorted(unknown)}")
        return cls(tuple(dims.get(d, IntervalSet.full(UNIVERSE[d])) for d in DIMENSIONS))

    def dim(self, name: str) -> IntervalSet:
        return self.sets[DIMENSIONS.index(name)]

    @property
    def is_empty(self) -> bool:
        return any(s.is_empty for s in self.sets)

    def intersect(self, other: Box) -> Box:
        return Box(tuple(a.intersect(b) for a, b in zip(self.sets, other.sets, strict=True)))

    def overlaps(self, other: Box) -> bool:
        return not self.intersect(other).is_empty

    def subset_of(self, other: Box) -> bool:
        return self.is_empty or all(a.subset_of(b) for a, b in zip(self.sets, other.sets, strict=True))

    def subtract(self, other: Box) -> list[Box]:
        """Disjoint boxes that together make up ``self`` minus ``other``."""
        if self.is_empty:
            return []
        if not self.overlaps(other):
            return [self]
        pieces: list[Box] = []
        core = list(self.sets)
        for idx, (mine, theirs) in enumerate(zip(self.sets, other.sets, strict=True)):
            outside = mine.subtract(theirs)
            if not outside.is_empty:
                pieces.append(Box(tuple(core[:idx]) + (outside,) + tuple(self.sets[idx + 1 :])))
            core[idx] = mine.intersect(theirs)
        return pieces

    @staticmethod
    def subtract_all(start: Iterable[Box], covers: Iterable[Box], max_pieces: int) -> list[Box] | None:
        """Remove every cover from every piece. ``None`` means the piece budget was exceeded."""
        pieces = list(start)
        for cover in covers:
            nxt: list[Box] = []
            for piece in pieces:
                nxt.extend(piece.subtract(cover))
            pieces = nxt
            if len(pieces) > max_pieces:
                return None
        return pieces
