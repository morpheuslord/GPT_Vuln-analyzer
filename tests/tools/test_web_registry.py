"""Cross-checks over the three web tools (tls, http, jwt): registration, rule ids, advice and imports.

These run the real rule engines against deliberately terrible inputs, so nearly every rule fires,
and then hold the output to the real standards deny-list rather than a test double.
"""

from __future__ import annotations

import ast
import importlib.metadata
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from gva.core.evidence import DeterministicReport
from gva.intel.standards import Standards
from gva.scope import SafetyTier
from gva.tools.http.checks import HttpChecker
from gva.tools.http.cors import CorsProbe, CorsResult
from gva.tools.http.models import HttpResponseRecord
from gva.tools.http.tool import HttpTool
from gva.tools.jwt.checks import JwtChecker
from gva.tools.jwt.decoder import JwtDecoder
from gva.tools.jwt.tool import JwtTool
from gva.tools.tls.checks import TlsChecker
from gva.tools.tls.models import CertInfo, CipherEntry, TlsObservation, VulnResult
from gva.tools.tls.profiles import ProfileCatalog
from gva.tools.tls.tool import TlsTool
from tests.tools.jwt.tokens import b64, make_jwe, make_token

NOW = datetime(2026, 12, 16, tzinfo=UTC)
SRC = Path(__file__).parents[2] / "src" / "gva" / "tools"
PACKAGES = {"tls": SRC / "tls", "http": SRC / "http", "jwt": SRC / "jwt"}
TOOLS: dict[str, tuple[type[Any], SafetyTier, dict[str, Any]]] = {
    "tls": (TlsTool, SafetyTier.SAFE_ACTIVE, {"target": "example.com"}),
    "http": (HttpTool, SafetyTier.SAFE_ACTIVE, {"url": "https://example.com/"}),
    "jwt": (JwtTool, SafetyTier.PASSIVE, {"token": "a.b.c"}),
}
PREFIXES = {"tls": ("TLS-",), "http": ("HTTP-", "CORS-"), "jwt": ("JWT-",)}
# Python packages none of the web tools may import: SSLyze is never used, testssl.sh is a process,
# and model clients belong to the pipeline, never to a tool.
FORBIDDEN_IMPORTS = (
    "sslyze", "testssl", "pydantic_ai", "openai", "anthropic", "litellm", "google.generativeai", "gva.llm.agents",
    "gva.llm.providers", "gva.llm.aggregate",
)  # fmt: skip


# ------------------------------------------------------------ worst cases


def worst_tls() -> list[DeterministicReport]:
    """Everything wrong at once, judged under every profile and by both engines."""
    cert = CertInfo(
        subject_cn="other.test", sans=["other.test"], issuer="CN=Self", not_before=NOW - timedelta(days=900),
        not_after=NOW - timedelta(days=1), key_type="RSA", key_bits=1024, sig_alg="sha1WithRSAEncryption",
        chain_trusted=False, chain_issues=["self-signed certificate"],
    )  # fmt: skip
    suites = ["RC4-SHA", "DES-CBC3-SHA", "AES128-SHA", "EXP-RC4-MD5", "NULL-SHA", "ADH-AES128-SHA"]
    reports = []
    for engine in ("testssl", "builtin"):
        obs = TlsObservation(
            engine=engine,  # type: ignore[arg-type]
            protocols={
                "SSLv2": True, "SSLv3": True, "TLSv1.0": True, "TLSv1.1": True, "TLSv1.2": False, "TLSv1.3": False,
            },
            ciphers={"TLSv1.2": [CipherEntry(name=n, bits=128, forward_secrecy=False) for n in suites]},
            certificate=cert, ocsp_stapling=False, hsts_max_age=0, server_cipher_order=False,
            vulnerabilities={name: VulnResult(vulnerable=True, detail="VULNERABLE") for name in (
                "HEARTBLEED", "ROBOT", "CCS_INJECTION", "DROWN", "FREAK", "LOGJAM", "POODLE", "SWEET32", "CRIME",
                "BEAST", "BREACH", "LUCKY13", "INSECURE_RENEGOTIATION", "CLIENT_RENEGOTIATION", "TICKETBLEED", "RC4",
            )},
            skipped=["something: requires testssl.sh"],
        )  # fmt: skip
        for profile in ProfileCatalog.names():
            reports.append(TlsChecker(ProfileCatalog.get(profile), NOW).check(obs, "example.com:443", "example.com"))
        weak_hsts = obs.model_copy(update={"hsts_max_age": 60, "protocols": {"TLSv1.2": True, "TLSv1.3": False}})
        reports.append(TlsChecker(ProfileCatalog.get("modern"), NOW).check(weak_hsts, "example.com:443", "example.com"))
    return reports


def worst_jwt() -> list[DeterministicReport]:
    far, past = int((NOW + timedelta(days=4000)).timestamp()), int((NOW - timedelta(days=1)).timestamp())
    tokens = [
        make_token(
            {
                "alg": "none",
                "kid": "../../etc/passwd",
                "jku": "http://keys.test/j",
                "x5u": "http://x.test/c",
                "jwk": {"kty": "RSA"},
                "crit": ["alg"],
                "zip": "DEF",
            },
            {"password": "x", "exp": "never", "nbf": far, "iat": far},
            sig="AAAA",
        ),  # fmt: skip
        make_token({"alg": "HS256", "jwk": {"kty": "oct"}}, {"exp": far, "nbf": far + 10, "iat": far + 10}),
        make_token({"alg": "HS999"}, {"exp": past, "iat": NOW.timestamp() + 3600}),
        make_token({"typ": "JWT"}, "not json"),
        make_jwe({"alg": "PBES2-HS256+A128KW", "p2c": 5_000_000}),
        make_jwe({"alg": "PBES2-HS256+A128KW", "p2c": 700_000, "p2s": b64(b"ab")}),
        make_jwe({"alg": "PBES2-HS256+A128KW", "p2c": 10, "p2s": b64(b"saltsaltsalt")}),
        make_jwe({"alg": "PBES2-HS256+A128KW", "p2c": "lots"}),
        make_jwe({"alg": "RSA1_5", "enc": "A128GCM"}),
    ]
    return [JwtChecker(NOW).check(JwtDecoder().decode(token)) for token in tokens]


def worst_http(standards: Standards) -> list[DeterministicReport]:
    headers = [
        ("content-type", "text/html"), ("x-xss-protection", "1; mode=block"), ("expect-ct", "max-age=1"),
        ("public-key-pins", "pin-sha256=x"), ("public-key-pins-report-only", "pin-sha256=x"),
        ("feature-policy", "camera 'none'"), ("server", "Apache/2.2.1"), ("x-powered-by", "PHP/5.4"),
        ("referrer-policy", "unsafe-url"), ("strict-transport-security", "max-age=10; preload"),
        ("strict-transport-security", "max-age=20"), ("x-frame-options", "DENY"), ("x-frame-options", "SAMEORIGIN"),
        ("content-security-policy",
         "script-src 'unsafe-inline' 'unsafe-eval' http://cdn.test ajax.googleapis.com *.cloudfront.net * 'nonce-abc'"),
        ("content-security-policy", ""),
        # The nonce above neutralises 'unsafe-inline' in that policy; this one has no nonce, so it stays unsafe.
        ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
    ]  # fmt: skip
    cookies = [
        "sessionid=abc", "__Host-x=1; Domain=example.com", "__Secure-y=1", "auth=1; SameSite=None; Max-Age=99999999",
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln; Domain=example.com", "=nameless",
    ]  # fmt: skip
    primary = HttpResponseRecord(
        url="https://example.com/", status=500, headers=headers, set_cookies=cookies, content_type="text/html",
        body_excerpt="<html></html>", blocked_redirect="https://evil.test/: out of scope",
    )  # fmt: skip
    second = primary.model_copy(update={"headers": [("content-security-policy", "script-src 'nonce-abc'")]})
    probes = [
        CorsProbe(name="reflect", origin="https://gva-probe-x.invalid", status=200, acao="https://gva-probe-x.invalid",
                  acac="true", reflected=True),
        CorsProbe(name="null", origin="null", status=200, acao="null", acac="true", reflected=True),
        CorsProbe(name="wild", origin="https://a.invalid", status=200, acao="*", acac="true"),
        CorsProbe(name="preflight", origin="https://gva-probe-x.invalid", status=200, acam="*", preflight=True),
    ]  # fmt: skip
    looks = [
        CorsProbe(name=name, origin=f"https://{name}.invalid", status=200, acao=f"https://{name}.invalid",
                  reflected=True)
        for name in ("prefix", "suffix", "dot", "subdomain", "http")
    ]  # fmt: skip
    plain_http = primary.model_copy(update={"url": "http://example.com/", "content_type": "application/json"})
    checker = HttpChecker(NOW, standards)
    return [
        checker.check("https://example.com/", primary, second, CorsResult(probes=probes, response_kind="json")),
        checker.check("https://example.com/", primary, None, CorsResult(probes=looks)),
        checker.check("http://example.com/", plain_http, None, None),
    ]


@pytest.fixture(scope="module")
def standards() -> Standards:
    return Standards.load()


@pytest.fixture(scope="module")
def reports(standards: Standards) -> dict[str, list[DeterministicReport]]:
    return {"tls": worst_tls(), "http": worst_http(standards), "jwt": worst_jwt()}


# ----------------------------------------------------------- registration


@pytest.mark.parametrize("name", sorted(TOOLS))
def test_entry_point_resolves_to_the_tool(name: str) -> None:
    cls, tier, minimal = TOOLS[name]
    entries = [ep for ep in importlib.metadata.entry_points(group="gva.tools") if ep.name == name]
    assert len(entries) == 1 and entries[0].load() is cls
    assert cls.spec.name == name and cls.spec.tier is tier
    assert cls().parse_inputs(minimal) is not None


def test_tls_is_available_without_testssl(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv("GVA_TESTSSL", raising=False)
    TlsTool().check_available()
    assert TlsTool.spec.required_binaries == () and TlsTool.spec.required_modules == ()


def test_jwt_input_takes_only_a_token() -> None:
    assert set(JwtTool.spec.input_model.model_fields) == {"token"}


# ------------------------------------------------------------- rule ids


def test_worst_cases_fire_many_rules(reports: dict[str, list[DeterministicReport]]) -> None:
    fired = {tool: {f.rule_id for r in rs for f in r.findings} for tool, rs in reports.items()}
    assert {"TLS-PROTO-SSL2", "TLS-SUITE-WEAK", "TLS-CERT-EXPIRED", "TLS-VULN-HEARTBLEED"} <= fired["tls"]
    assert {"HTTP-CSP-UNSAFE-INLINE", "HTTP-COOKIE-PREFIX", "CORS-REFLECT-CREDS", "CORS-PREFIX-SUFFIX"} <= fired["http"]
    assert {"JWT-ALG-NONE", "JWT-KID-INJECTION", "JWT-P2C-HIGH", "JWT-ALG-RSA15"} <= fired["jwt"]


def test_rule_ids_use_their_tool_prefix_and_never_overlap(reports: dict[str, list[DeterministicReport]]) -> None:
    fired = {tool: {f.rule_id for r in rs for f in r.findings} for tool, rs in reports.items()}
    for tool, rule_ids in fired.items():
        assert all(rule.startswith(PREFIXES[tool]) for rule in rule_ids), (tool, rule_ids)
        assert all(rule == rule.upper() and " " not in rule for rule in rule_ids)
    assert not (fired["tls"] & fired["http"] or fired["tls"] & fired["jwt"] or fired["http"] & fired["jwt"])


def test_reports_are_internally_consistent(reports: dict[str, list[DeterministicReport]]) -> None:
    for report in (r for rs in reports.values() for r in rs):
        known = {fact.fact_id for fact in report.facts}
        assert all(set(f.fact_refs) <= known for f in report.findings)
        assert all(fact.raw_span is None or fact.raw_span in known for fact in report.facts)


def test_only_the_cors_probe_rule_says_exploitable(reports: dict[str, list[DeterministicReport]]) -> None:
    for report in (r for rs in reports.values() for r in rs):
        for finding in report.findings:
            if "exploitable" in finding.title.lower():
                assert finding.rule_id == "CORS-REFLECT-CREDS"


def test_every_rule_text_passes_the_real_deny_list(
    reports: dict[str, list[DeterministicReport]], standards: Standards
) -> None:
    for report in (r for rs in reports.values() for r in rs):
        for finding in report.findings:
            for text in (finding.remediation, finding.description, finding.title):
                assert not standards.deprecated_advice(text), (finding.rule_id, text)


@pytest.mark.parametrize("tool", [TlsTool(), HttpTool(), JwtTool()], ids=["tls", "http", "jwt"])
def test_instructions_pass_the_real_deny_list(tool: Any, standards: Standards) -> None:
    assert not standards.deprecated_advice(tool.instructions())


# ---------------------------------------------------------------- imports


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text("utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


@pytest.mark.parametrize("package", sorted(PACKAGES))
def test_no_forbidden_imports(package: str) -> None:
    files = [*PACKAGES[package].glob("*.py"), SRC / "web_report.py"]
    assert files
    for path in files:
        for name in _imports(path):
            assert not any(name == bad or name.startswith(bad + ".") for bad in FORBIDDEN_IMPORTS), (path.name, name)


def test_importing_the_tools_opens_no_connection() -> None:
    code = (
        "import socket\n"
        "def boom(*a, **k):\n"
        "    raise SystemExit('network used at import time')\n"
        "socket.socket.connect = boom\n"
        "socket.create_connection = boom\n"
        "socket.getaddrinfo = boom\n"
        "import gva.tools.tls.tool, gva.tools.http.tool, gva.tools.jwt.tool\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert result.returncode == 0, result.stderr[-2000:]
