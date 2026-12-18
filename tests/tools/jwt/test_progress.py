"""Live progress from the jwt tool: a stage per step, never the token or its claims."""

from __future__ import annotations

from gva.tools.jwt.models import JwtInput
from gva.tools.jwt.tool import JwtTool
from tests.tools.jwt.tokens import make_token
from tests.tools.progress_recorder import ProgressRecorder, null_ctx

FUTURE = 4_102_444_800


async def test_decoded_token_reports_its_fingerprint_only() -> None:
    token = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "alice-secret-subject", "exp": FUTURE})
    recorder = ProgressRecorder()
    raw = await JwtTool().collect(JwtInput(token=token), recorder.ctx())  # type: ignore[arg-type]
    fingerprint = raw.subject.removeprefix("jwt:")
    assert recorder.stages() == [
        "jwt: decoding token",
        f"jwt: decoded token {fingerprint}; checking it against RFC 8725",
    ]
    assert recorder.warnings() == []
    shown = recorder.text()
    assert token not in shown and token.split(".")[1] not in shown and "alice-secret-subject" not in shown


async def test_undecodable_token_is_a_warning_with_the_code() -> None:
    recorder = ProgressRecorder()
    raw = await JwtTool().collect(JwtInput(token="not.a-token"), recorder.ctx())  # type: ignore[arg-type]
    code = raw.data["error"]
    assert recorder.stages() == ["jwt: decoding token"]
    assert recorder.warnings() == [f"jwt: the token could not be decoded ({code})"]
    assert "not.a-token" not in recorder.text()


async def test_progress_does_not_change_the_observation() -> None:
    token = make_token({"alg": "none"}, {"sub": "s"})
    loud = await JwtTool().collect(JwtInput(token=token), ProgressRecorder().ctx())  # type: ignore[arg-type]
    quiet = await JwtTool().collect(JwtInput(token=token), null_ctx())  # type: ignore[arg-type]
    assert (loud.subject, loud.data) == (quiet.subject, quiet.data)
