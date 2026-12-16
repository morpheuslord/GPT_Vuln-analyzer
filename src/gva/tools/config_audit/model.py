"""Vendor-neutral firewall model: every parser produces these, the analyser only reads these."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from gva.tools.config_audit.spaces import Box

# Actions that end rule evaluation and decide the packet's fate.
PERMIT_ACTIONS = frozenset({"accept"})
DENY_ACTIONS = frozenset({"drop", "reject"})

MAX_RULE_TEXT = 2000


@dataclass(frozen=True)
class FwRule:
    """One firewall rule reduced to the packets it matches and what it does with them.

    ``opaque`` means the rule uses a match the model cannot represent (a rate limit, a
    string match, ...). Its ``box`` is then a superset of what it really matches, so the
    analyser never lets it cover another rule.
    """

    index: int
    table: str
    chain: str
    position: int
    action: str
    box: Box
    opaque: bool
    line_no: int
    text: str

    @property
    def rule_id(self) -> str:
        return f"{self.table}/{self.chain}#{self.position}"

    @property
    def verdict(self) -> str | None:
        """``permit``, ``deny`` or ``None`` for rules that do not end evaluation (jump, log, return)."""
        if self.action in PERMIT_ACTIONS:
            return "permit"
        if self.action in DENY_ACTIONS:
            return "deny"
        return None

    @property
    def terminal(self) -> bool:
        return self.verdict is not None


@dataclass
class RuleChain:
    """Ordered rules of one chain and its default policy (``None`` when there is none)."""

    table: str
    name: str
    policy: str | None = None
    rules: list[FwRule] = field(default_factory=list)


@dataclass
class FirewallPolicy:
    """Everything a firewall config parser found, plus what it could not understand."""

    source: str
    chains: dict[tuple[str, str], RuleChain] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def chain(self, table: str, name: str) -> RuleChain:
        return self.chains.setdefault((table, name), RuleChain(table, name))

    def rules(self) -> Iterator[FwRule]:
        for chain in self.chains.values():
            yield from chain.rules

    @property
    def rule_count(self) -> int:
        return sum(len(c.rules) for c in self.chains.values())

    def find(self, rule_id: str) -> FwRule | None:
        return next((r for r in self.rules() if r.rule_id == rule_id), None)
