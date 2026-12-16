import re
from collections import Counter
from collections.abc import Iterable

from evals.harness.outputs import AnalystOutput

RENAME_PREFIX = re.compile(r"^r-")


class ConsistencyMeter:
    """How often runs that should agree do agree.

    Outputs are grouped (a perturbation group, or one fixture across trials). Each output is reduced to
    the set of (cited facts, severity) pairs, so wording and fact id renames do not count as a difference.
    The score of a group is the share of outputs equal to the most common set; the result is the mean over groups.
    """

    @staticmethod
    def signature(output: AnalystOutput) -> frozenset[tuple[tuple[str, ...], int]]:
        return frozenset(
            (tuple(sorted(RENAME_PREFIX.sub("", r) for r in c.evidence_refs)), int(c.severity))
            for c in output.final_claims
        )

    def measure(self, grouped: Iterable[tuple[str, AnalystOutput]]) -> float | None:
        groups: dict[str, list[frozenset]] = {}
        for key, output in grouped:
            if output.error is None:
                groups.setdefault(key, []).append(self.signature(output))
        scores = [max(Counter(sigs).values()) / len(sigs) for sigs in groups.values() if len(sigs) >= 2]
        return sum(scores) / len(scores) if scores else None
