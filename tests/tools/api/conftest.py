"""Shared fakes. ``FakeGuard`` switches single gates on and off; tests that need the real rules use ``ScopeGuard``."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

from gva.errors import ScopeViolation
from gva.scope import Limits, Scope
from gva.tools.api.executor import ReplayExecutor
from gva.tools.api.models import ApiInputs, Identity

sys.path.insert(0, str(Path(__file__).parents[2] / "fixtures" / "api"))

from vuln_app import VulnApp

BASE = "http://api.test"


class FakeGuard:
    """Duck-typed ScopeGuard: allows one host, with switches for the safety gates."""

    def __init__(self, hosts=("api.test",), intrusive=False, state_changing=False, rps=10_000.0):
        self.hosts, self.intrusive, self.state_changing = set(hosts), intrusive, state_changing
        # Same public accessors as ScopeGuard; tests run the rate limit flat out unless they say otherwise.
        self.limits = Limits(requests_per_second=rps)
        self.scope = Scope(limits=self.limits)

    def check_target(self, target):
        host = urlsplit(target).hostname or target
        if host not in self.hosts:
            raise ScopeViolation(f"{host} is outside the scope")
        return SimpleNamespace(host=host, value=target)

    def check_resolved(self, name, ips):
        return None

    def check_tier(self, tier):
        if tier.value == "intrusive" and not self.intrusive:
            raise ScopeViolation("intrusive not allowed")

    def check_state_changing(self):
        if not self.state_changing:
            raise ScopeViolation("state changing not allowed")


async def fake_resolve(host):
    return ["10.0.0.5"]


def identities(owned=False):
    return [
        Identity(label="anon", kind="anonymous"),
        Identity(label="alice", token_env="ALICE_TOKEN", owned=owned, owns={"orders": ["1", "2"], "users": ["1"]}),
        Identity(label="bob", token_env="BOB_TOKEN", owned=owned, owns={"orders": ["3"], "users": ["2"]}),
    ]


ENV = {"ALICE_TOKEN": "tok-alice-secret", "BOB_TOKEN": "tok-bob-secret"}


def make_inputs(**kw):
    base = dict(base_url=BASE, spec_path="spec.yaml", identities=identities(kw.pop("owned", False)))
    return ApiInputs(**{**base, **kw})


def make_executor(app=None, inputs=None, spec=None, guard=None, transport=None, **kw):
    if transport is None:
        transport = httpx.ASGITransport(app=app or VulnApp())
    elif transport == "default":
        transport = None  # real httpx transport, so respx can intercept it
    return ReplayExecutor(
        guard or FakeGuard(),
        inputs or make_inputs(),
        spec,
        fake_resolve,
        transport=transport,
        env=ENV,
        rps=1000.0,
        **kw,
    )


@pytest.fixture
def factory():
    return make_executor


FIXTURES = Path(__file__).parents[2] / "fixtures" / "api"


def load_spec():
    from gva.tools.api.spec import SpecParser

    return SpecParser().parse_text((FIXTURES / "vuln_spec.yaml").read_text(), "vuln_spec")


async def run_plan(executor, requests):
    """Send planned requests, skipping the ones policy refuses (as the tool does)."""
    from gva.tools.api.executor import ReplayRefused

    for request in requests:
        try:
            await executor.execute(request)
        except ReplayRefused:
            continue
    return executor.records


async def probe(flaws=(), inputs=None, planner_method="plan_read_probes", guard=None):
    """Run one planner against a VulnApp with the given flaws; returns (records, skips, spec, inputs, app)."""
    from gva.tools.api.graph import DependencyGraph
    from gva.tools.api.planner import ProbePlanner

    spec = load_spec()
    inputs = inputs or make_inputs()
    app = VulnApp(set(flaws))
    executor = make_executor(app, inputs=inputs, spec=spec, guard=guard)
    reqs, skips = getattr(ProbePlanner(spec, DependencyGraph(spec), inputs), planner_method)()
    records = await run_plan(executor, reqs)
    return records, skips, spec, inputs, app


class FakeCtx:
    """The RunContext members the tool uses: the guard, DNS resolution and the progress reporter."""

    def __init__(self, guard=None, progress=None):
        from gva.core.progress import ProgressReporter

        self.guard = guard or FakeGuard()
        self.run_id = "run-test"
        self.progress = progress or ProgressReporter(None, self.run_id)

    async def resolve(self, host):
        return ["10.0.0.5"]


def gql_identities(owned=False, extra_alice_ids=()):
    from vuln_app import VulnApp  # noqa: F401  (keeps the fixture path on sys.path)

    from gva.tools.api.oracles import GlobalIdCodec

    ids = identities(owned)
    ids[1] = ids[1].model_copy(
        update={
            "owns": {
                **ids[1].owns,
                "orders": ["1", "2", *extra_alice_ids],
                # Both of alice's orders, so reading her own neighbour ID is not mistaken for a foreign read.
                "graphql": [GlobalIdCodec.encode("Order", "1"), GlobalIdCodec.encode("Order", "2")],
            }
        }
    )
    ids[2] = ids[2].model_copy(update={"owns": {**ids[2].owns, "graphql": [GlobalIdCodec.encode("Order", "3")]}})
    return ids


def full_inputs(**kw):
    owned = kw.pop("owned", False)
    extra = kw.pop("extra_alice_ids", ())
    return ApiInputs(
        base_url=BASE,
        spec_path=FIXTURES / "vuln_spec.yaml",
        graphql_path="/graphql",
        version_prefixes=["/v1", "/v2"],
        identities=gql_identities(owned, extra),
        **kw,
    )
