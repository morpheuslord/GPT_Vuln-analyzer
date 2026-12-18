"""The api report says which spec was read, what it declares, which checks ran and what was sent."""

from __future__ import annotations

import httpx
import pytest
from vuln_app import VulnApp

from gva.tools.api.models import ApiInputs, ApiObservation
from gva.tools.api.tool import ApiTool
from tests.tools.api.conftest import BASE, ENV, FIXTURES, FakeCtx, FakeGuard, full_inputs


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_spec_only_run_names_the_spec_and_sends_nothing() -> None:
    app = VulnApp()
    tool = ApiTool(transport=httpx.ASGITransport(app=app), env=ENV)
    inputs = ApiInputs(base_url=BASE, spec_path=FIXTURES / "vuln_spec.yaml")
    report = tool.analyse(await tool.collect(inputs, FakeCtx(FakeGuard(hosts=()))))
    cov = report.coverage
    found = items(cov)
    assert found["spec"] == "vuln_spec.yaml (OpenAPI 3.0.3)"
    assert found["operations"].split(" on ")[0] == str(len(tool._load_spec(FIXTURES / "vuln_spec.yaml").operations))
    assert found["requests sent"] == "none"
    assert found["differential checks run"].startswith("none")
    assert cov.summary.endswith("sent no requests.")
    assert cov.sample and all(line.split(" ")[0].isupper() for line in cov.sample)
    assert app.requests == []


async def test_probing_run_counts_requests_without_tokens() -> None:
    app = VulnApp({"bola"})
    tool = ApiTool(transport=httpx.ASGITransport(app=app), env=ENV)
    raw = await tool.collect(full_inputs(), FakeCtx())
    cov = tool.analyse(raw).coverage
    found = items(cov)
    sent = len(raw.data["records"])
    assert sent > 0 and found["requests sent"].startswith(f"{sent:,} to ")
    assert "alice" in found["requests sent"] and "bob" in found["requests sent"]
    assert "OwnerVsOther" in found["differential checks run"]
    assert " as " in cov.sample[0] and " -> " in cov.sample[0]
    blob = cov.model_dump_json()
    assert all(token not in blob for token in ENV.values())


async def test_traffic_only_run() -> None:
    tool = ApiTool(env=ENV)
    inputs = ApiInputs(base_url=BASE, har_path=FIXTURES / "traffic.har")
    cov = tool.analyse(await tool.collect(inputs, FakeCtx(FakeGuard(hosts=())))).coverage
    assert items(cov)["spec"] == "none given or none could be loaded"
    assert int(items(cov)["traffic entries read"]) > 0


def test_swagger_version_is_recorded() -> None:
    from gva.tools.api.spec import SpecParser

    spec = SpecParser().parse_text('{"swagger": "2.0", "host": "api.test", "paths": {}}')
    assert spec.version == "2.0"
    coverage = ApiTool.coverage(ApiObservation(base_url=BASE, spec=spec))
    assert coverage.empty_reason == "the spec lists no operations"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('[{"label": "alice", "token_env": "A"}]', ["alice"]),
        ("[{label: alice, token_env: A}, {label: bob, token_env: B}]", ["alice", "bob"]),
        ("{label: alice, token_env: A}", ["alice"]),
    ],
)
def test_identities_accept_cli_text(value: str, expected: list[str]) -> None:
    inputs = ApiInputs.model_validate({"base_url": BASE, "spec_path": "s.yaml", "identities": value})
    assert [i.label for i in inputs.identities] == expected


def test_plain_lists_accept_commas_and_bad_text_is_refused() -> None:
    inputs = ApiInputs.model_validate(
        {"base_url": BASE, "spec_path": "s.yaml", "version_prefixes": "/v1, /v2", "extra_deny_paths": "/admin"}
    )
    assert inputs.version_prefixes == ["/v1", "/v2"] and inputs.extra_deny_paths == ["/admin"]
    with pytest.raises(ValueError, match="JSON or YAML"):
        ApiInputs.model_validate({"base_url": BASE, "spec_path": "s.yaml", "identities": "[{label: [unclosed"})
    with pytest.raises(ValueError, match="too long"):
        ApiInputs.model_validate({"base_url": BASE, "spec_path": "s.yaml", "identities": "[" + " " * 70_000 + "]"})
