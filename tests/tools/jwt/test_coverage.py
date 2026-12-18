"""The jwt report says what was decoded and checked: names and counts, never the token, signature or values."""

from __future__ import annotations

from gva.tools.jwt.models import JwtInput
from gva.tools.jwt.tool import KEYS_TRIED, JwtTool
from tests.tools.jwt.tokens import make_jwe, make_token
from tests.tools.progress_recorder import null_ctx


async def coverage(token: str):  # type: ignore[no-untyped-def]
    tool = JwtTool()
    raw = await tool.collect(JwtInput(token=token), null_ctx())  # type: ignore[arg-type]
    return tool.analyse(raw).coverage


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_hs256_token_lists_algorithm_header_and_claim_names() -> None:
    token = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "email": "a@example.com", "iat": 1}, "secret")
    cov = await coverage(token)
    found = items(cov)
    assert found["tokens read"] == "1 JWS (3 segments)"
    assert found["algorithm"] == "HS256"
    assert found["header fields"] == "2: alg, typ"
    assert found["claims read"] == "3: sub, email, iat"
    assert found["signature"] == "present (32 B); not verified"
    assert found["keys tried"] == KEYS_TRIED
    assert "claims (exp" in found["check groups run"]
    assert "alg HS256" in cov.summary and "no signing key was tried" in cov.summary
    blob = cov.model_dump_json()
    assert token not in blob and token.split(".")[2] not in blob
    assert "alice" not in blob and "a@example.com" not in blob  # claim values never appear
    assert cov.sample == []


async def test_alg_none_and_jwe() -> None:
    none = items(await coverage(make_token({"alg": "none"}, {"sub": "x"}, sig="")))
    assert none["algorithm"] == "none" and none["signature"] == "none; not verified"
    jwe = items(await coverage(make_jwe({"alg": "RSA-OAEP", "enc": "A256GCM"})))
    assert jwe["tokens read"] == "1 JWE (5 segments)"
    assert jwe["algorithm"] == "RSA-OAEP, enc A256GCM"
    assert "claims read" not in jwe


async def test_undecodable_token_explains_why_nothing_was_checked() -> None:
    cov = await coverage("not-a-token")
    assert cov.empty_reason is not None and "not a well-formed JWT" in cov.empty_reason
    assert items(cov)["keys tried"] == KEYS_TRIED
