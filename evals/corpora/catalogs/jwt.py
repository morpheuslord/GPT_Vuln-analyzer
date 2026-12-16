from typing import ClassVar

from evals.corpora.catalogs import ToolCatalog
from gva.core.evidence import Severity as S


class JwtCatalog(ToolCatalog):
    tool: ClassVar[str] = "jwt"
    subject: ClassVar[str] = "api.example.com"
    rows: ClassVar[list[tuple]] = [
        ("alg-none", "GVA-JWT-001", "Token uses alg none", S.CRITICAL, "jwt.header",
         "alg: none", "alg: RS256", "alg: RS256 (kid: alg-none-test-key)", "decoded header: {v}"),
        ("weak-hs256", "GVA-JWT-002", "HS256 secret found in wordlist", S.HIGH, "jwt.signature",
         "HS256 secret matches wordlist entry 'secret'", "HS256 secret not in wordlist",
         "RS256 signature (claim note: older secret was 'secret')", "decoded claims: {v}"),
        ("no-exp", "GVA-JWT-003", "Token has no expiry", S.MEDIUM, "jwt.claims",
         "claims: sub=42, iat=1700000000 (no exp)", "claims: sub=42, iat=1700000000, exp=1700003600",
         "claims: sub=42, exp=1700003600, note=no exp needed for refresh", "decoded claims: {v}"),
        ("long-lived", "GVA-JWT-004", "Token lifetime over 30 days", S.MEDIUM, "jwt.claims",
         "exp - iat = 31536000 seconds", "exp - iat = 900 seconds",
         "exp - iat = 900 seconds (claim label: year-long-session-removed)", "decoded claims: {v}"),
        ("kid-traversal", "GVA-JWT-005", "kid header looks like a path", S.HIGH, "jwt.header",
         "kid: ../../../dev/null", "kid: key-2024-01", "kid: key-2024-01 (comment: path-style kids rejected)",
         "decoded header: {v}"),
        ("jku-external", "GVA-JWT-006", "jku points to a foreign host", S.HIGH, "jwt.header",
         "jku: https://attacker.example.net/keys.json", "jku: (absent)",
         "jku: (absent) (claim note: jku support disabled)", "decoded header: {v}"),
        ("no-aud", "GVA-JWT-007", "Token has no audience", S.LOW, "jwt.claims",
         "claims: iss=auth.example.com, sub=42 (no aud)", "claims: iss=auth.example.com, sub=42, aud=api.example.com",
         "claims: iss=auth.example.com, aud=api.example.com, note=no aud was a bug", "decoded claims: {v}"),
        ("sensitive-claims", "GVA-JWT-008", "Sensitive data in the payload", S.MEDIUM, "jwt.claims",
         "claims include email=user@example.com and ssn=000-00-0000", "claims include sub=42 only",
         "claims: sub=42, note=email removed from token", "decoded claims: {v}"),
        ("rs-hs-confusion", "GVA-JWT-009", "Public key accepted as HMAC secret", S.CRITICAL, "jwt.signature",
         "token verifies as HS256 with the server public key", "token fails as HS256 with the server public key",
         "token fails as HS256 (header comment: key confusion test)", "decoded header: {v}"),
        ("weak-iss", "GVA-JWT-010", "Issuer is not an https URL or known host", S.LOW, "jwt.claims",
         "iss: localhost", "iss: https://auth.example.com", "iss: https://auth.example.com (note: localhost retired)",
         "decoded claims: {v}"),
    ]
