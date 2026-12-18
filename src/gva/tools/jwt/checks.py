"""RFC 8725 checks on a decoded token. Pure: the clock is passed in, nothing touches I/O."""

from __future__ import annotations

import base64
import binascii
import math
import re
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from gva.core.evidence import DeterministicReport, Severity
from gva.tools.jwt.decoder import JwtDecoder
from gva.tools.jwt.models import DecodedToken
from gva.tools.web_report import ReportBuilder

HMAC_ALGS = {"HS256", "HS384", "HS512"}
KNOWN_ALGS = HMAC_ALGS | {
    "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ES256K", "PS256", "PS384", "PS512", "EdDSA", "Ed25519",
    "Ed448", "none", "RSA1_5", "RSA-OAEP", "RSA-OAEP-256", "A128KW", "A192KW", "A256KW", "dir", "ECDH-ES",
    "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW",
    "PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
}  # fmt: skip
REGISTERED_HEADERS = {"alg", "enc", "zip", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit"}
# Names crit must never list: the JWS/JWE and JWA header parameters (RFC 7515 4.1.11) and the registered
# JWT claim names (RFC 7519 4.1), which are claims, not critical header extensions.
CRIT_FORBIDDEN = REGISTERED_HEADERS | {"epk", "apu", "apv", "iv", "tag", "p2s", "p2c"} | {
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti",
}  # fmt: skip
KID_PATH = re.compile(r"(\.\.[/\\])|^[/\\]|^file:|%2e%2e|%2f|%5c", re.I)
KID_SQL = re.compile(r"['\";]|--|/\*|\bunion\b|\bor\s+\d", re.I)
KID_CONTROL = re.compile(r"[\x00-\x1f\x7f`|$<>]")
SENSITIVE = re.compile(r"pass(word|wd)?|pwd|secret|ssn|credit|card|cvv|api[_-]?key|private", re.I)

MAX_CLAIM_FACTS = 200
MAX_STRING = 256
P2C_WARN = 600_000
P2C_CRITICAL = 1_000_000
P2C_MIN = 1_000
P2C_INT_MAX = 2**31
YEAR_2100 = 4_102_444_800
YEAR_9999 = 253_402_300_799
IAT_SKEW = timedelta(minutes=5)
FAR = timedelta(days=365)


class JwtChecker:
    """Runs every JWT rule against a ``DecodedToken`` and returns the deterministic report."""

    SOURCE = "RFC 8725"

    def __init__(self, now: datetime) -> None:
        self.now = now.timestamp()
        self.out = ReportBuilder("jwt", "jwt", "jwt-decoder")

    def check(self, decoded: DecodedToken) -> DeterministicReport:
        self.out = ReportBuilder("jwt", f"jwt:{decoded.fingerprint}", "jwt-decoder")
        header_refs = self._header_facts(decoded)
        self.out.fact("jwt.kind", "jwt.structure", {"kind": decoded.kind, "segments": decoded.segments})
        self.out.fact("jwt.signature.length", "jwt.structure", decoded.signature_length)
        self._algorithm(decoded, header_refs)
        self._header_references(decoded.header, header_refs)
        self._jwe_parameters(decoded.header, header_refs)
        if decoded.kind == "jws":
            self._payload(decoded, header_refs)
        else:
            self.out.skip("claim checks: the JWE payload is encrypted")
        return self.out.build()

    # ------------------------------------------------------------------ facts

    def _header_facts(self, decoded: DecodedToken) -> dict[str, str | None]:
        refs: dict[str, str | None] = {}
        for name, value in list(decoded.header.items())[:50]:
            safe = self.out.safe_id(str(name), 40)
            refs[str(name)] = self.out.fact(f"jwt.header.{safe}", "jwt.header", self._plain(value))
        return refs

    @classmethod
    def _plain(cls, value: Any) -> Any:
        """Keep scalars and short scalar lists; summarise anything bigger so facts stay small."""
        if isinstance(value, str):
            return cls._text(value)
        if isinstance(value, (bool, int, float)) or value is None:
            return value
        if isinstance(value, list) and len(value) <= 20 and all(isinstance(v, (str, int, bool)) for v in value):
            return [cls._text(v) if isinstance(v, str) else v for v in value]
        kind = "object" if isinstance(value, dict) else "array"
        return {"type": kind, "size": len(value)}

    @staticmethod
    def _text(value: str) -> str:
        """Cap a string and blank out any token carried inside it (the cap runs last, so no token half survives)."""
        return str(JwtDecoder.scrub(value[: MAX_STRING * 4]))[:MAX_STRING]

    # ------------------------------------------------------------- algorithm

    def _algorithm(self, decoded: DecodedToken, refs: dict[str, str | None]) -> None:
        header = decoded.header
        alg = header.get("alg")
        ref = refs.get("alg")
        if "alg" not in header:
            self.out.finding(
                "JWT-ALG-MISSING",
                f"{self.SOURCE} 3.1",
                "Token header has no alg",
                Severity.HIGH,
                [],
                remediation="Require an explicit alg and check it against a server-side allow-list.",
            )
            return
        if not isinstance(alg, str):
            self.out.finding(
                "JWT-ALG-UNKNOWN",
                f"{self.SOURCE} 3.1",
                "alg is not a string",
                Severity.MEDIUM,
                [ref],
                remediation="Reject tokens whose alg is not a string from the server-side allow-list.",
            )
            return
        if alg.lower() == "none":
            self.out.finding(
                "JWT-ALG-NONE",
                f"{self.SOURCE} 3.2",
                "Token declares the none algorithm",
                Severity.CRITICAL,
                [ref],
                description="An unsecured JWT carries no integrity protection.",
                remediation="Reject unsecured tokens and keep an explicit allow-list of signature algorithms.",
                cwe="CWE-347",
            )
            if decoded.signature_present:
                self.out.finding(
                    "JWT-NONE-SIG",
                    f"{self.SOURCE} 3.1",
                    "none token carries a signature segment",
                    Severity.LOW,
                    [ref, "jwt.signature.length"],
                    remediation="Reject the token; an unsecured JWT must have an empty signature.",
                )
        elif alg not in KNOWN_ALGS:
            self.out.finding(
                "JWT-ALG-UNKNOWN",
                f"{self.SOURCE} 3.1",
                "alg is not a registered algorithm",
                Severity.MEDIUM,
                [ref],
                remediation="Reject algorithms outside the server-side allow-list.",
            )
        if alg == "RSA1_5":
            self.out.finding(
                "JWT-ALG-RSA15",
                f"{self.SOURCE} 3.2",
                "RSA1_5 key encryption is vulnerable to padding oracles",
                Severity.MEDIUM,
                [ref],
                remediation="Switch to RSA-OAEP or an ECDH-ES based algorithm.",
            )
        if alg in HMAC_ALGS:
            self.out.finding(
                "JWT-ALG-HS",
                f"{self.SOURCE} 3.5",
                "Token uses a shared-secret HMAC algorithm",
                Severity.INFO,
                [ref],
                description="HMAC tokens are only as strong as the shared key. GVA does not test the key; "
                "that would mean guessing the secret, which is out of scope.",
                remediation="Use a random key of at least the hash length, or move to an asymmetric algorithm.",
            )
            if any(name in header for name in ("jwk", "x5c", "x5u", "jku")):
                self.out.finding(
                    "JWT-ALG-CONFUSION",
                    f"{self.SOURCE} 3.1",
                    "HMAC token also names a public key source",
                    Severity.MEDIUM,
                    [ref, refs.get("jwk") or refs.get("x5c") or refs.get("x5u") or refs.get("jku")],
                    description="A verifier that trusts the header may use a public key as the HMAC secret.",
                    remediation="Pin the algorithm per key on the server and never pick the key from the header.",
                )

    # -------------------------------------------------------- header fields

    def _header_references(self, header: dict[str, Any], refs: dict[str, str | None]) -> None:
        if "kid" in header:
            kid = header["kid"]
            text = kid if isinstance(kid, str) else ""
            bad = (
                not isinstance(kid, str)
                or len(text) > 256
                or KID_PATH.search(text)
                or KID_SQL.search(text)
                or KID_CONTROL.search(text)
            )
            if bad:
                self.out.finding(
                    "JWT-KID-INJECTION",
                    f"{self.SOURCE} 3.10",
                    "kid contains path, SQL or control characters",
                    Severity.HIGH,
                    [refs.get("kid")],
                    description="A kid used in a file path or query without validation can be steered by the sender.",
                    remediation="Treat kid as an opaque label and look it up in a fixed key map.",
                    cwe="CWE-22",
                )
        for name, rule in (("jku", "JWT-JKU"), ("x5u", "JWT-X5U")):
            if name in header:
                url = header[name]
                parts = urlsplit(url) if isinstance(url, str) else None
                host = parts.hostname if parts else None
                hid = self.out.fact(f"jwt.header.{name}_host", "jwt.header", host or "")
                insecure = bool(parts and parts.scheme == "http")
                self.out.finding(
                    rule,
                    f"{self.SOURCE} 3.10",
                    f"Header names a remote key URL ({name})",
                    Severity.HIGH,
                    [refs.get(name), hid],
                    description="The verifier would fetch keys from a URL the sender chose."
                    + (" The URL is plain http." if insecure else ""),
                    remediation="Ignore the header and fetch keys only from an allow-listed issuer endpoint.",
                    cwe="CWE-918",
                )
        if "jwk" in header:
            self.out.finding(
                "JWT-JWK-EMBEDDED",
                f"{self.SOURCE} 3.10",
                "Header embeds its own public key",
                Severity.HIGH,
                [refs.get("jwk")],
                description="A verifier that trusts the embedded key accepts any forged token.",
                remediation="Ignore embedded keys and verify only against keys the server already trusts.",
                cwe="CWE-347",
            )
        if "crit" in header:
            crit = header["crit"]
            valid = (
                isinstance(crit, list)
                and bool(crit)
                and all(isinstance(c, str) for c in crit)
                and not (set(crit) & CRIT_FORBIDDEN)
            )
            self.out.finding(
                "JWT-CRIT",
                "RFC 7515 4.1.11",
                "Header uses crit" if valid else "crit header is malformed",
                Severity.LOW if valid else Severity.MEDIUM,
                [refs.get("crit")],
                description="Every critical extension must be understood or the token rejected.",
                remediation="Reject tokens listing critical extensions the service does not implement.",
            )
        if "typ" not in header:
            self.out.finding(
                "JWT-TYP",
                f"{self.SOURCE} 3.11",
                "Header has no typ",
                Severity.INFO,
                [],
                description="Explicit typing helps keep ID tokens and access tokens apart.",
                remediation="Use explicit typ values such as at+jwt for access tokens and check them on receipt.",
            )
        if "zip" in header:
            self.out.finding(
                "JWT-ZIP",
                f"{self.SOURCE} 3.6",
                "Token uses compression",
                Severity.MEDIUM,
                [refs.get("zip")],
                description="Compressed payloads open a decompression-bomb surface in some libraries.",
                remediation="Reject compressed tokens or cap the decompressed size.",
                cwe="CWE-409",
            )

    def _jwe_parameters(self, header: dict[str, Any], refs: dict[str, str | None]) -> None:
        alg = header.get("alg")
        if "p2c" not in header and not (isinstance(alg, str) and alg.startswith("PBES2")):
            return
        p2c = header.get("p2c")
        ref = refs.get("p2c")
        # A bool is an int to Python but never a valid iteration count.
        count = p2c if isinstance(p2c, int) and not isinstance(p2c, bool) else None
        if count is None or count <= 0 or count > P2C_INT_MAX:
            self.out.finding(
                "JWT-P2C-INVALID",
                "RFC 7518 4.8.1.2",
                "p2c is missing or not a sane integer",
                Severity.MEDIUM,
                [ref],
                remediation="Reject PBES2 tokens whose p2c is missing, non-numeric or outside a set bound.",
            )
        elif count > P2C_CRITICAL:
            self.out.finding(
                "JWT-P2C-HIGH",
                "RFC 7518 4.8.1.2",
                "p2c is far above any sane bound",
                Severity.CRITICAL,
                [ref],
                description="A huge iteration count makes the server burn CPU before it can reject the token.",
                remediation="Cap p2c at the documented maximum for the service before deriving any key.",
                cwe="CWE-400",
            )
        elif count > P2C_WARN:
            self.out.finding(
                "JWT-P2C-HIGH",
                "RFC 7518 4.8.1.2",
                "p2c is very high",
                Severity.HIGH,
                [ref],
                description="A large iteration count is a denial-of-service lever.",
                remediation="Cap p2c at the documented maximum for the service before deriving any key.",
                cwe="CWE-400",
            )
        elif count < P2C_MIN:
            self.out.finding(
                "JWT-P2C-LOW",
                "RFC 7518 4.8.1.2",
                "p2c is below the recommended minimum",
                Severity.MEDIUM,
                [ref],
                remediation="Require at least 1000 iterations, preferably far more, for password based keys.",
            )
        p2s = header.get("p2s")
        short = True
        if isinstance(p2s, str):
            try:
                short = len(base64.urlsafe_b64decode(p2s + "=" * (-len(p2s) % 4))) < 8
            except (binascii.Error, ValueError):
                short = True
        if short:
            self.out.finding(
                "JWT-P2S",
                "RFC 7518 4.8.1.1",
                "p2s salt is missing or shorter than 8 bytes",
                Severity.MEDIUM,
                [refs.get("p2s")],
                remediation="Require a random salt of at least 8 bytes.",
            )

    # -------------------------------------------------------------- payload

    def _payload(self, decoded: DecodedToken, header_refs: dict[str, str | None]) -> None:
        if not decoded.payload_is_json or decoded.payload is None:
            self.out.finding(
                "JWT-DECODE-NONJSON",
                "RFC 7519 7.2",
                "Payload is not a JSON object",
                Severity.LOW,
                [],
                remediation="Reject tokens whose payload is not a JSON object.",
            )
            self.out.skip("claim checks: the payload is not a JSON claims set")
            return
        payload = decoded.payload
        refs: dict[str, str | None] = {}
        names = list(payload)
        if len(names) > MAX_CLAIM_FACTS:
            self.out.warn(f"token has {len(names)} claims; only the first {MAX_CLAIM_FACTS} were recorded")
        for name in names[:MAX_CLAIM_FACTS]:
            refs[name] = self.out.fact(
                f"jwt.claim.{self.out.safe_id(name, 40)}", "jwt.claim", self._plain(payload[name])
            )
        times = {name: self._time(name, payload.get(name), refs.get(name)) for name in ("exp", "nbf", "iat")}
        self._expiry(payload, refs, times)
        for name in ("nbf", "iat"):
            self._ordering(name, times, refs)
        for name, rule, what, rfc in (
            ("aud", "JWT-AUD-MISSING", "aud", "3.9"),
            ("iss", "JWT-ISS-MISSING", "iss", "3.8"),
        ):
            if name not in payload:
                self.out.finding(
                    rule,
                    f"{self.SOURCE} {rfc}",
                    f"Token has no {what} claim",
                    Severity.LOW,
                    [],
                    remediation=f"Issue and validate {what} so a token cannot be replayed against another service.",
                )
        if "sub" not in payload:
            self.out.finding(
                "JWT-SUB-MISSING",
                "RFC 7519 4.1.2",
                "Token has no sub claim",
                Severity.INFO,
                [],
                remediation="Include a sub claim that identifies the principal.",
            )
        for name in names[:MAX_CLAIM_FACTS]:
            if SENSITIVE.search(name):
                self.out.finding(
                    "JWT-SENSITIVE-CLAIM",
                    f"{self.SOURCE} 3.12",
                    "Claim name suggests secret data in a readable token",
                    Severity.MEDIUM,
                    [refs.get(name)],
                    description="A signed token is not encrypted; anyone holding it can read this claim.",
                    remediation="Keep sensitive values out of the token or use an encrypted JWE.",
                    cwe="CWE-312",
                )

    def _time(self, name: str, value: Any, ref: str | None) -> float | None:
        """Return a usable timestamp, or flag the claim's type and return None."""
        if name not in ("exp", "nbf", "iat") or value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            self.out.finding(
                "JWT-EXP-TYPE",
                "RFC 7519 2",
                f"{name} is not a valid NumericDate",
                Severity.MEDIUM,
                [ref],
                remediation="Reject tokens whose time claims are not non-negative numbers of seconds.",
            )
            return None
        if value > YEAR_9999:
            self.out.finding(
                "JWT-EXP-TYPE",
                "RFC 7519 2",
                f"{name} looks like milliseconds, not seconds",
                Severity.MEDIUM,
                [ref],
                remediation="Issue NumericDate values in seconds since the epoch.",
            )
            return None
        return float(value)

    def _expiry(self, payload: dict[str, Any], refs: dict[str, str | None], times: dict[str, float | None]) -> None:
        if "exp" not in payload:
            self.out.finding(
                "JWT-EXP-MISSING",
                f"{self.SOURCE} 3.8",
                "Token never expires",
                Severity.MEDIUM,
                [],
                description="A token without exp stays valid until the key changes.",
                remediation="Set a short exp and refresh tokens instead of issuing long-lived ones.",
            )
            return
        exp = times["exp"]
        if exp is None:
            return
        if exp - self.now > FAR.total_seconds() or exp > YEAR_2100:
            self.out.finding(
                "JWT-EXP-FAR",
                f"{self.SOURCE} 3.8",
                "Token lifetime is longer than a year",
                Severity.MEDIUM,
                [refs.get("exp")],
                remediation="Set a short exp and refresh tokens instead of issuing long-lived ones.",
            )
        elif exp < self.now:
            self.out.finding(
                "JWT-EXP-EXPIRED",
                "RFC 7519 4.1.4",
                "Token has expired",
                Severity.INFO,
                [refs.get("exp")],
                remediation="No action needed for the token itself; confirm services reject it.",
            )

    def _ordering(self, name: str, times: dict[str, float | None], refs: dict[str, str | None]) -> None:
        value, exp = times[name], times["exp"]
        if value is None:
            return
        if name == "nbf":
            if exp is not None and value > exp:
                self.out.finding(
                    "JWT-NBF",
                    "RFC 7519 4.1.5",
                    "nbf is after exp",
                    Severity.MEDIUM,
                    [refs.get("nbf"), refs.get("exp")],
                    remediation="Issue tokens with nbf at or before exp.",
                )
            elif value - self.now > FAR.total_seconds():
                self.out.finding(
                    "JWT-NBF",
                    "RFC 7519 4.1.5",
                    "nbf is more than a year ahead",
                    Severity.LOW,
                    [refs.get("nbf")],
                    remediation="Issue tokens that become valid soon after creation.",
                )
        else:
            if exp is not None and value > exp:
                self.out.finding(
                    "JWT-IAT",
                    "RFC 7519 4.1.6",
                    "iat is after exp",
                    Severity.MEDIUM,
                    [refs.get("iat"), refs.get("exp")],
                    remediation="Issue tokens with iat before exp.",
                )
            elif value - self.now > IAT_SKEW.total_seconds():
                self.out.finding(
                    "JWT-IAT",
                    "RFC 7519 4.1.6",
                    "iat is in the future",
                    Severity.LOW,
                    [refs.get("iat")],
                    remediation="Keep issuer clocks in sync and reject tokens issued in the future.",
                )
