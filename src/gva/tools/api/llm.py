"""The only way the LLM touches the target: ``request_replay``, a typed-slot request to the executor.

The model names an operation, two identities and an object label. It never supplies a URL,
method, header or ID value. The executor still applies every policy check, and only the owner-versus-other
oracle (code, not the model) decides whether a replay confirms anything.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel
from pydantic_ai import Tool as AgentTool

from gva.core.findings import Claim, VerificationStatus
from gva.tools.api.checks import ApiChecks
from gva.tools.api.executor import HttpTransport, RateLimiter, ReplayExecutor, ReplayPolicy, ReplayRefused
from gva.tools.api.graph import DependencyGraph
from gva.tools.api.models import ApiInputs, ApiObservation, ApiSpec, ReplayRequest
from gva.tools.api.oracles import OracleContext, OwnerVsOtherOracle, Role
from gva.tools.api.planner import ProbePlanner

if TYPE_CHECKING:
    from gva.scope import ScopeGuard


@dataclass
class ReplaySession:
    """What a finished collect() leaves behind so later replays share its guard, caps and budget."""

    guard: ScopeGuard
    resolve: Callable[[str], Awaitable[list[str]]]
    inputs: ApiInputs
    spec: ApiSpec | None
    limiter: RateLimiter
    policy: ReplayPolicy


class ReplayOutcome(BaseModel):
    """What the model is told about a replay. No bodies, no tokens: statuses and field paths only."""

    status_victim: int | None = None
    status_actor: int | None = None
    equal_fields: list[str] = []
    oracle_result: Literal["confirmed", "not_confirmed", "inconclusive"] = "inconclusive"
    replays_left: int = 0
    error: str | None = None


class ReplayBroker:
    """Validates the model's typed slots, runs the replay, and remembers which oracle results back a claim."""

    def __init__(
        self, session: ReplaySession, obs: ApiObservation, transport: HttpTransport | None, env: Mapping[str, str]
    ) -> None:
        self.session = session
        self.transport = transport
        self.env = env
        self.spec = session.spec
        self.remaining = session.inputs.max_llm_replays
        self.labels = {label: ref for ref, label in ApiChecks.object_labels(obs.records).items()}
        self.results: list[tuple[str, str, str]] = []  # (op_id, subject, oracle_result)

    def tools(self) -> list[AgentTool[Any]]:
        return [
            AgentTool(
                self.request_replay,
                name="request_replay",
                description=(
                    "Replay one read-only object request as the victim and as the actor, then compare. "
                    "Slots: op_id from the facts, actor and victim identity labels, object label like obj-1."
                ),
            )
        ]

    def _validate(self, op_id: str, actor: str, victim: str, object_label: str) -> tuple[Any, str, str]:
        if self.spec is None:
            raise ReplayRefused("no spec is loaded")
        try:
            op = self.spec.operation(op_id)
        except KeyError:
            raise ReplayRefused(f"unknown operation {op_id!r}") from None
        planner = ProbePlanner(self.spec, DependencyGraph(self.spec), self.session.inputs)
        graph = DependencyGraph(self.spec)
        if op.method != "GET" or op.credential_like or op.object_param is None or len(graph.chain(op)) != 1:
            raise ReplayRefused("only plain GET object operations can be replayed")
        users = {u.label: u for u in planner.users}
        if actor not in users or victim not in users or actor == victim:
            raise ReplayRefused("actor and victim must be two different user identities")
        ref = self.labels.get(object_label)
        resource = graph.resource_of(op) or ""
        if ref is None or ref not in users[victim].owns.get(resource, []):
            raise ReplayRefused("unknown object label for this victim")
        path = planner.fill(op, ref)
        if path is None:
            raise ReplayRefused("object ID is not safe to use in a path")
        return op, path, ref

    async def request_replay(self, op_id: str, actor: str, victim: str, object_label: str) -> ReplayOutcome:
        """Replay a GET as victim and actor for the same object and report what the oracle says."""
        if self.remaining <= 0:
            return ReplayOutcome(error="replay budget exhausted", replays_left=0)
        try:
            op, path, ref = self._validate(op_id, actor, victim, object_label)
        except ReplayRefused as exc:
            return ReplayOutcome(error=exc.reason, replays_left=self.remaining)
        self.remaining -= 1
        s = self.session
        executor = ReplayExecutor(
            s.guard,
            s.inputs,
            s.spec,
            s.resolve,
            transport=self.transport,
            env=self.env,
            limiter=s.limiter,
            policy=s.policy,
        )
        try:
            owner = await executor.execute(self._request(op_id, path, victim, Role.OWNER, ref))
            other = await executor.execute(self._request(op_id, path, actor, Role.OTHER, ref))
        except ReplayRefused as exc:
            return ReplayOutcome(error=exc.reason, replays_left=self.remaining)
        finally:
            await executor.aclose()
        hits = OwnerVsOtherOracle().evaluate([owner, other], OracleContext(s.spec, s.inputs))
        confirmed = any(h.severity >= 3 for h in hits)
        result: Literal["confirmed", "not_confirmed", "inconclusive"] = (
            "confirmed" if confirmed else "not_confirmed" if not other.ok else "inconclusive"
        )
        self.results.append((op_id, f"{op.method} {op.path}", result))
        return ReplayOutcome(
            status_victim=owner.status,
            status_actor=other.status,
            replays_left=self.remaining,
            oracle_result=result,
            equal_fields=sorted({p for h in hits if h.field_diff for p in h.field_diff.shared_equal}),
        )

    @staticmethod
    def _request(op_id: str, path: str, identity: str, role: Role, ref: str) -> ReplayRequest:
        return ReplayRequest(
            op_id=op_id, method="GET", path=path, identity=identity, oracle="llm", object_ref=ref, purpose=role.value
        )

    # A replay only tests object-level access, so it can only settle a claim about object-level access.
    ACCESS_WORDS = re.compile(r"bola|idor|object[- ]level|access|authori[sz]|owner|another (user|identity)", re.I)

    def recheck(self, claim: Claim) -> VerificationStatus | None:
        """VERIFIED only when a replay of the claimed operation was confirmed by the oracle; never from wording.

        The claim must name the replayed operation as its subject (``GET /path`` or the operation id) and be
        about object-level access. Wording can only stop a match, never create one.
        """
        subject = claim.subject.strip()
        if not self.ACCESS_WORDS.search(f"{claim.title} {claim.reasoning}"):
            return None
        matched = [r for op_id, replayed, r in self.results if subject in (op_id, replayed)]
        if "confirmed" in matched:
            return VerificationStatus.VERIFIED
        if matched and all(r == "not_confirmed" for r in matched):
            return VerificationStatus.REFUTED
        return None
