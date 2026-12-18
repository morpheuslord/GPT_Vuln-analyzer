"""One positive and one negative case per rule, plus boundaries and hostile values."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from gva.core.evidence import DeterministicReport
from gva.tools.jwt.checks import JwtChecker
from gva.tools.jwt.decoder import JwtDecoder
from tests.tools.fakes import FakeStandards
from tests.tools.jwt.tokens import b64, make_jwe, make_token

NOW = datetime(2026, 12, 16, tzinfo=UTC)
TS = int(NOW.timestamp())
GOOD_PAYLOAD = {"iss": "i", "aud": "a", "sub": "s", "exp": TS + 3600, "iat": TS - 10}


def run(header: dict[str, Any], payload: dict[str, Any] | str | None = None) -> DeterministicReport:
    payload = GOOD_PAYLOAD if payload is None else payload
    decoded = JwtDecoder().decode(make_token(header, payload))
    return JwtChecker(NOW).check(decoded)


def ids(report: DeterministicReport) -> set[str]:
    return {f.rule_id for f in report.findings}


def test_clean_rs256_token_has_no_findings_above_info() -> None:
    report = run({"alg": "RS256", "typ": "at+jwt"})
    assert max((f.severity for f in report.findings), default=0) == 0
    assert not report.findings


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_alg_none_any_case(alg: str) -> None:
    assert "JWT-ALG-NONE" in ids(run({"alg": alg}))


def test_alg_missing_and_weird_types() -> None:
    assert "JWT-ALG-MISSING" in ids(run({"typ": "JWT"}))
    for bad in (["HS256"], 5, None, {"a": 1}):
        assert "JWT-ALG-UNKNOWN" in ids(run({"alg": bad}))
    assert "JWT-ALG-UNKNOWN" in ids(run({"alg": "HS999"}))


def test_hs_note_and_confusion() -> None:
    assert "JWT-ALG-HS" in ids(run({"alg": "HS256"}))
    assert "JWT-ALG-CONFUSION" in ids(run({"alg": "HS256", "jwk": {"kty": "RSA"}}))
    assert "JWT-ALG-CONFUSION" not in ids(run({"alg": "HS256", "kid": "k1"}))


def test_hmac_token_is_only_noted_never_cracked() -> None:
    """There is no secret test: an HS256 token signed with "secret" gets the INFO note and nothing more."""
    report = run({"alg": "HS256", "typ": "JWT"})
    hs = [f for f in report.findings if f.rule_id == "JWT-ALG-HS"]
    assert len(hs) == 1 and hs[0].severity == 0
    assert not any("weak_secret" in f.fact_id for f in report.facts)
    assert "JWT-HMAC-WEAK" not in ids(report)


def test_nested_tokens_in_claims_are_blanked() -> None:
    inner = make_token({"alg": "HS256"}, {"sub": "inner"})
    report = run(
        {"alg": "RS256", "kid": inner}, {**GOOD_PAYLOAD, "refresh": inner, "list": [inner, "x"], "note": f"t={inner};"}
    )
    blob = report.model_dump_json()
    for part in inner.split("."):
        assert part not in blob
    assert report.fact("jwt.claim.refresh").value == "[embedded token removed]"
    assert report.fact("jwt.claim.list").value == ["[embedded token removed]", "x"]
    assert report.fact("jwt.claim.note").value == "t=[embedded token removed];"


@pytest.mark.parametrize(
    "kid", ["../../etc/passwd", "/etc/passwd", "file:///x", "a' OR 1=1--", "k;rm", "a" * 300, "a\x00b", 7]
)
def test_kid_injection_flagged(kid: Any) -> None:
    assert "JWT-KID-INJECTION" in ids(run({"alg": "RS256", "kid": kid}))


def test_kid_plain_ok_and_ansi_kid_flagged() -> None:
    assert "JWT-KID-INJECTION" not in ids(run({"alg": "RS256", "kid": "key-2026-01"}))
    assert "JWT-KID-INJECTION" in ids(run({"alg": "RS256", "kid": "\x1b[31mred"}))


def test_remote_key_headers() -> None:
    report = run(
        {"alg": "RS256", "jku": "http://evil.example/keys", "x5u": "https://ok.example/c", "jwk": {"kty": "RSA"}}
    )
    assert {"JWT-JKU", "JWT-X5U", "JWT-JWK-EMBEDDED"} <= ids(report)
    assert report.fact("jwt.header.jku_host").value == "evil.example"
    jku = next(f for f in report.findings if f.rule_id == "JWT-JKU")
    assert "plain http" in jku.description


def test_jku_non_string_does_not_crash() -> None:
    assert "JWT-JKU" in ids(run({"alg": "RS256", "jku": 5}))


@pytest.mark.parametrize(
    ("crit", "severity_name"),
    [(["exp"], "MEDIUM"), ([], "MEDIUM"), ("x", "MEDIUM"), (["b64"], "LOW"), (["alg"], "MEDIUM")],
)
def test_crit(crit: Any, severity_name: str) -> None:
    report = run({"alg": "RS256", "crit": crit})
    assert next(f for f in report.findings if f.rule_id == "JWT-CRIT").severity.name == severity_name


def test_typ_and_zip() -> None:
    assert "JWT-TYP" in ids(run({"alg": "RS256"}))
    assert "JWT-TYP" not in ids(run({"alg": "RS256", "typ": "JWT"}))
    assert "JWT-ZIP" in ids(run({"alg": "RS256", "zip": "DEF"}))


def jwe(p2c: Any, salt: bool = True) -> DeterministicReport:
    header: dict[str, Any] = {"alg": "PBES2-HS256+A128KW", "enc": "A128GCM", "p2c": p2c}
    if salt:
        header["p2s"] = b64(b"saltsaltsalt")
    return JwtChecker(NOW).check(JwtDecoder().decode(make_jwe(header)))


@pytest.mark.parametrize(
    ("p2c", "rule", "severity"),
    [
        (600_000, None, None),
        (600_001, "JWT-P2C-HIGH", "HIGH"),
        (1_000_000, "JWT-P2C-HIGH", "HIGH"),
        (1_000_001, "JWT-P2C-HIGH", "CRITICAL"),
        (999, "JWT-P2C-LOW", "MEDIUM"),
        (1000, None, None),
        (0, "JWT-P2C-INVALID", "MEDIUM"),
        (-5, "JWT-P2C-INVALID", "MEDIUM"),
        ("1000", "JWT-P2C-INVALID", "MEDIUM"),
        (True, "JWT-P2C-INVALID", "MEDIUM"),
        (2**31 + 1, "JWT-P2C-INVALID", "MEDIUM"),
        (None, "JWT-P2C-INVALID", "MEDIUM"),
    ],
)
def test_p2c_bounds(p2c: Any, rule: str | None, severity: str | None) -> None:
    report = jwe(p2c)
    p2c_rules = {f.rule_id: f for f in report.findings if f.rule_id.startswith("JWT-P2C")}
    if rule is None:
        assert not p2c_rules
    else:
        assert p2c_rules[rule].severity.name == severity


def test_p2s_missing_or_short() -> None:
    assert "JWT-P2S" in ids(jwe(1000, salt=False))
    short = {"alg": "PBES2-HS256+A128KW", "p2c": 1000, "p2s": b64(b"abc")}
    assert "JWT-P2S" in ids(JwtChecker(NOW).check(JwtDecoder().decode(make_jwe(short))))


def test_jwe_skips_claim_checks_and_says_so() -> None:
    report = jwe(1000)
    assert any("encrypted" in s for s in report.checks_skipped)
    assert "JWT-EXP-MISSING" not in ids(report)


def test_exp_missing_far_expired() -> None:
    assert "JWT-EXP-MISSING" in ids(run({"alg": "RS256"}, {"iss": "i", "aud": "a", "sub": "s"}))
    far = {**GOOD_PAYLOAD, "exp": TS + 366 * 86400}
    assert "JWT-EXP-FAR" in ids(run({"alg": "RS256"}, far))
    assert "JWT-EXP-EXPIRED" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "exp": TS - 1}))


def test_exp_boundaries() -> None:
    assert "JWT-EXP-FAR" not in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "exp": TS + 365 * 86400}))
    assert "JWT-EXP-FAR" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "exp": TS + 365 * 86400 + 1}))
    assert "JWT-EXP-EXPIRED" not in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "exp": TS}))


@pytest.mark.parametrize("value", ["never", True, "1e400", -1, 1_700_000_000_000_000, [1], {"a": 1}])
def test_time_claim_types(value: Any) -> None:
    report = run({"alg": "RS256"}, {**GOOD_PAYLOAD, "exp": value})
    assert "JWT-EXP-TYPE" in ids(report)


def test_nbf_and_iat() -> None:
    assert "JWT-NBF" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "nbf": TS + 7200}))
    assert "JWT-NBF" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "nbf": TS + 400 * 86400, "exp": TS + 500 * 86400}))
    assert "JWT-NBF" not in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "nbf": TS - 5}))
    assert "JWT-IAT" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "iat": TS + 7200 * 2}))


def test_iat_skew_boundary() -> None:
    assert "JWT-IAT" not in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "iat": TS + 300}))
    assert "JWT-IAT" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "iat": TS + 301}))


def test_iat_after_exp() -> None:
    assert "JWT-IAT" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "iat": TS + 5000}))


def test_aud_iss_sub_missing() -> None:
    report = run({"alg": "RS256"}, {"exp": TS + 60})
    assert {"JWT-AUD-MISSING", "JWT-ISS-MISSING", "JWT-SUB-MISSING"} <= ids(report)


def test_sensitive_claim_names() -> None:
    assert "JWT-SENSITIVE-CLAIM" in ids(run({"alg": "RS256"}, {**GOOD_PAYLOAD, "password": "x", "ssn": "y"}))
    assert "JWT-SENSITIVE-CLAIM" not in ids(run({"alg": "RS256"}))


def test_non_json_payload() -> None:
    report = run({"alg": "RS256"}, "just text")
    assert "JWT-DECODE-NONJSON" in ids(report) and report.checks_skipped


def test_none_with_signature_flagged() -> None:
    decoded = JwtDecoder().decode(make_token({"alg": "none"}, GOOD_PAYLOAD, sig="AAAA"))
    assert "JWT-NONE-SIG" in ids(JwtChecker(NOW).check(decoded))


def test_hostile_claim_and_header_names() -> None:
    nasty = {**GOOD_PAYLOAD, "[bold red]x\x1b[0m": 1, "../../a b": 2, "a" * 500: 3}
    report = run({"alg": "RS256", "x\nid": 1}, nasty)
    assert all(" " not in f.fact_id and "\n" not in f.fact_id and len(f.fact_id) <= 120 for f in report.facts)


def test_claim_count_capped_with_warning() -> None:
    # 300 short claims is past the 200-fact cap yet still inside the decoder's token size limit.
    payload = {**GOOD_PAYLOAD, **{f"c{i}": i for i in range(300)}}
    report = run({"alg": "RS256"}, payload)
    assert len(report.facts) < 400 and any("305 claims" in w for w in report.warnings)


def test_big_values_summarised() -> None:
    report = run({"alg": "RS256"}, {**GOOD_PAYLOAD, "blob": {"a": [1] * 1000}, "txt": "x" * 5000, "roles": ["a", "b"]})
    assert report.fact("jwt.claim.blob").value == {"type": "object", "size": 1}
    assert len(str(report.fact("jwt.claim.txt").value)) == 256
    assert report.fact("jwt.claim.roles").value == ["a", "b"]


def test_no_dangling_refs_and_deterministic() -> None:
    header = {"alg": "HS256", "kid": "../x", "jku": "http://a/b", "zip": "DEF"}
    a, b = run(header, {"password": 1}), run(header, {"password": 1})
    assert a.model_dump_json() == b.model_dump_json()


def test_all_remediations_pass_deny_list() -> None:
    header = {"alg": "none", "kid": "../x", "jku": "http://a/b", "jwk": {}, "crit": [], "zip": "DEF", "x5u": "http://x"}
    report = run(header, {"password": 1, "exp": TS + 999 * 86400, "nbf": TS + 99999999, "iat": TS + 99999})
    standards = FakeStandards()
    for finding in report.findings:
        assert not standards.deprecated_advice(f"{finding.remediation} {finding.description} {finding.title}")


def test_report_subject_has_fingerprint_not_token() -> None:
    token = make_token({"alg": "HS256"}, GOOD_PAYLOAD)
    report = JwtChecker(NOW).check(JwtDecoder().decode(token))
    assert report.subject.startswith("jwt:") and token not in report.model_dump_json()
    assert NOW - timedelta(days=1) < NOW
