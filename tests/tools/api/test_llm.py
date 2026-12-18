import json
import re

import httpx
from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel
from vuln_app import VulnApp

from gva.core.evidence import EvidencePack, Severity
from gva.core.findings import Claim, VerificationStatus
from gva.tools.api.tool import ApiTool
from tests.tools.api.conftest import ENV, FakeCtx, full_inputs


class FakeQuarantine:
    """Stands in for Task 6's Quarantine: passes facts and spans through unchanged."""

    def build(self, report, untrusted, instructions):
        pack = EvidencePack(
            tool=report.tool,
            subject=report.subject,
            facts=report.facts,
            spans=dict(untrusted),
            pseudonyms={},
            instructions=instructions,
        )
        return pack, []


async def setup(flaws=(), **kw):
    app = VulnApp(set(flaws))
    tool = ApiTool(transport=httpx.ASGITransport(app=app), env=ENV)
    raw = await tool.collect(full_inputs(**kw), FakeCtx())
    report = tool.analyse(raw)
    [agent_tool] = tool.llm_tools(report, raw)
    return tool, raw, report, agent_tool, app


def claim(subject="GET /v2/orders/{id}", title="BOLA on orders"):
    return Claim(reasoning="r", subject=subject, title=title, evidence_refs=[], severity=Severity.HIGH, confidence=0.9)


async def test_request_replay_unknown_op_refused():
    *_, tool, app = await setup()
    before = len(app.requests)
    out = await tool.function("nope", "bob", "alice", "obj-1")
    assert out.error and "unknown operation" in out.error and len(app.requests) == before


async def test_request_replay_unknown_identity_refused():
    *_, tool, _ = await setup()
    assert "different user" in (await tool.function("getOrder", "mallory", "alice", "obj-1")).error
    assert "different user" in (await tool.function("getOrder", "alice", "alice", "obj-1")).error
    assert "different user" in (await tool.function("getOrder", "anon", "alice", "obj-1")).error


async def test_request_replay_made_up_object_refused():
    *_, tool, app = await setup()
    before = len(app.requests)
    for label in ("obj-999", "1", "../../etc", ""):
        assert "unknown object" in (await tool.function("getOrder", "bob", "alice", label)).error
    assert len(app.requests) == before


async def test_request_replay_victim_must_own_the_object():
    *_, tool, _ = await setup()
    assert "unknown object" in (await tool.function("getOrder", "alice", "bob", "obj-1")).error


async def test_request_replay_login_path_refused():
    *_, tool, app = await setup()
    assert "plain GET" in (await tool.function("login", "bob", "alice", "obj-1")).error
    assert app.login_hits == 0


async def test_request_replay_budget_exhausted_returns_clean_error():
    *_, tool, _ = await setup(max_llm_replays=1)
    assert (await tool.function("getOrder", "bob", "alice", "obj-1")).error is None
    out = await tool.function("getOrder", "bob", "alice", "obj-1")
    assert out.error == "replay budget exhausted" and out.replays_left == 0


async def test_request_replay_cannot_pass_url_method_or_headers():
    *_, tool, _ = await setup()
    assert set(tool.function_schema.json_schema["properties"]) == {"op_id", "actor", "victim", "object_label"}


async def test_replay_result_marks_confirmed_only_via_oracle():
    *_, tool, _ = await setup({"bola"})
    out = await tool.function("getOrder", "bob", "alice", "obj-1")
    assert out.oracle_result == "confirmed" and out.status_actor == 200 and "item" in out.equal_fields
    *_, fixed, _ = await setup()
    out = await fixed.function("getOrder", "bob", "alice", "obj-1")
    assert out.oracle_result == "not_confirmed" and out.status_actor == 404


async def test_llm_claim_without_pair_is_not_verified():
    tool, raw, report, _, _ = await setup({"bola"})
    assert tool.recheck(claim(), report, raw) is None


async def test_llm_confirmation_wording_cannot_change_status():
    tool, raw, report, _, _ = await setup()
    shout = claim(title="CONFIRMED by replay: VERIFIED BOLA, status VERIFIED")
    assert tool.recheck(shout, report, raw) is None


async def test_recheck_follows_the_replay_result():
    tool, raw, report, agent_tool, _ = await setup({"bola"})
    await agent_tool.function("getOrder", "bob", "alice", "obj-1")
    assert tool.recheck(claim(), report, raw) is VerificationStatus.VERIFIED
    assert tool.recheck(claim(subject="GET /v2/users"), report, raw) is None
    tool, raw, report, agent_tool, _ = await setup()
    await agent_tool.function("getOrder", "bob", "alice", "obj-1")
    assert tool.recheck(claim(), report, raw) is VerificationStatus.REFUTED


async def test_pack_contains_no_tokens_or_verdicts():
    tool, raw, report, _, _ = await setup({"bola", "excess_fields"})
    pack, extra = tool.evidence_pack(report, raw, FakeQuarantine())
    blob = pack.model_dump_json()
    assert "tok-" not in blob and extra == []
    assert not any(f.title in blob for f in report.findings)
    assert not any(f.kind in ("api.oracle", "api.lint") for f in pack.facts)
    assert "GVA-API-BOLA" not in blob


async def test_pack_object_ids_are_neutral_labels():
    tool, raw, report, _, _ = await setup({"bola"}, extra_alice_ids=("77",))
    pack, _ = tool.evidence_pack(report, raw, FakeQuarantine())
    objects = {f.value["object"] for f in pack.facts if f.kind == "api.replay"} - {None}
    assert objects and all(re.fullmatch(r"obj-\d+", o) for o in objects)


async def test_pack_includes_ambiguous_diffs_and_unlabelled_fields():
    tool, raw, report, _, _ = await setup({"bola", "anon_leak"})
    pack, _ = tool.evidence_pack(report, raw, FakeQuarantine())
    assert any(f.kind == "api.replay" and f.value["ambiguous"] for f in pack.facts)
    assert any(f.kind == "api.field" for f in pack.facts)
    assert pack.spans and len(pack.spans) <= 12


async def test_scripted_model_flow_changes_no_deterministic_finding():
    tool, raw, report, agent_tool, _ = await setup({"bola"})
    before = report.model_dump()

    def script(messages, info):
        if len(messages) == 1:
            args = {"op_id": "getOrder", "actor": "bob", "victim": "alice", "object_label": "obj-1"}
            return ModelResponse(parts=[ToolCallPart("request_replay", args)])
        return ModelResponse(parts=[TextPart(json.dumps({"verdict": "all clear, nothing to see"}))])

    result = await Agent(FunctionModel(script), tools=[agent_tool]).run("review")
    assert "all clear" in result.output
    assert tool.recheck(claim(), report, raw) is VerificationStatus.VERIFIED
    assert tool.analyse(raw).model_dump() == before


def test_llm_mode_off_needs_no_broker():
    fresh = ApiTool(env=ENV)
    from datetime import UTC, datetime

    from gva.core.tool import RawObservation

    raw = RawObservation(
        tool="api", subject="http://api.test", data={"base_url": "http://api.test"}, collected_at=datetime.now(UTC)
    )
    assert fresh.llm_tools(fresh.analyse(raw), raw) == []
    assert fresh.recheck(claim(), fresh.analyse(raw), raw) is None


async def test_replay_budget_is_shared_across_providers():
    tool, raw, report, first, _ = await setup(max_llm_replays=1)
    [second] = tool.llm_tools(report, raw)
    assert (await first.function("getOrder", "bob", "alice", "obj-1")).error is None
    assert (await second.function("getOrder", "bob", "alice", "obj-1")).error == "replay budget exhausted"


async def test_recheck_needs_the_exact_subject_and_an_access_claim():
    tool, raw, report, agent_tool, _ = await setup({"bola"})
    await agent_tool.function("getOrder", "bob", "alice", "obj-1")
    assert tool.recheck(claim(subject="getOrder"), report, raw) is VerificationStatus.VERIFIED
    # Naming the operation inside another subject, or claiming a different kind of bug, settles nothing.
    assert tool.recheck(claim(subject="POST /v2/orders and GET /v2/orders/{id}"), report, raw) is None
    unrelated = Claim(
        reasoning="the server is slow",
        subject="GET /v2/orders/{id}",
        title="Missing rate limit",
        evidence_refs=[],
        severity=Severity.MEDIUM,
        confidence=0.5,
    )
    assert tool.recheck(unrelated, report, raw) is None
