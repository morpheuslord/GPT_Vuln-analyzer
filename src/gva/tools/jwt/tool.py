"""The ``jwt`` tool: passive, offline decoding and RFC 8725 checks.

Triage only. The tool reads what a token declares (algorithm, key references, lifetime,
claims) and flags the risky parts. It never verifies, forges, re-signs or cracks a token.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from gva.core.evidence import DeterministicReport, DetFinding, EvidencePack, Severity
from gva.core.findings import Claim, VerificationStatus
from gva.core.run import RunContext
from gva.core.tool import RawObservation, Tool, ToolSpec
from gva.llm.quarantine import Quarantine
from gva.scope import SafetyTier
from gva.tools.jwt.checks import JwtChecker
from gva.tools.jwt.decoder import JwtDecodeError, JwtDecoder
from gva.tools.jwt.evidence import INSTRUCTIONS, JwtEvidenceBuilder
from gva.tools.jwt.models import DecodedToken, JwtInput
from gva.tools.web_report import ReportBuilder

# Phrases a claim might use, mapped to the rules of which at least one must have fired for the claim to hold.
CLAIM_RULES = {
    "alg none": ("JWT-ALG-NONE",),
    "alg: none": ("JWT-ALG-NONE",),
    "'none' algorithm": ("JWT-ALG-NONE",),
    "none algorithm": ("JWT-ALG-NONE",),
    "never expires": ("JWT-EXP-MISSING",),
    "no expiry": ("JWT-EXP-MISSING",),
    "kid injection": ("JWT-KID-INJECTION",),
    "algorithm confusion": ("JWT-ALG-CONFUSION",),
}
# Statements about the signing secret. Nothing in the evidence can show them, because the tool
# deliberately never tries to guess or crack the key.
SECRET_PHRASES = ("weak secret", "weak key", "guessable secret", "cracked", "brute-force", "brute force")


class JwtTool(Tool[JwtInput]):
    """Decodes a token in code, checks it against RFC 8725 and never lets a model see the raw token."""

    spec = ToolSpec(
        name="jwt",
        summary="Decode a JSON Web Token in code and check it against RFC 8725 (algorithms, headers, claims, p2c).",
        tier=SafetyTier.PASSIVE,
        input_model=JwtInput,
    )

    async def collect(self, inputs: JwtInput, ctx: RunContext) -> RawObservation:
        """The raw token is used here and nowhere else; the observation holds decoded JSON only."""
        data: dict[str, Any]
        subject = "jwt:invalid"
        # Progress names the decoder's error code and the token's fingerprint, never the token or its claims.
        await ctx.progress.stage("jwt: decoding token")
        try:
            decoded = JwtDecoder().decode(inputs.token.get_secret_value())
        except JwtDecodeError as exc:
            data = {"error": exc.code}
            await ctx.progress.warning(f"jwt: the token could not be decoded ({exc.code})", code=exc.code)
        else:
            data = {"decoded": decoded.model_dump(), "error": None}
            subject = f"jwt:{decoded.fingerprint}"
            await ctx.progress.stage(f"jwt: decoded token {decoded.fingerprint}; checking it against RFC 8725")
        return RawObservation(tool="jwt", subject=subject, data=data, collected_at=datetime.now(UTC))

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        if raw.data.get("error"):
            out = ReportBuilder("jwt", raw.subject, "jwt-decoder")
            fid = out.fact("jwt.decode_error", "jwt.structure", raw.data["error"])
            out.warn(f"the token could not be decoded: {raw.data['error']}")
            out.finding(
                "JWT-DECODE-ERROR",
                "RFC 7519 7.2",
                "Input is not a well-formed JWT",
                Severity.INFO,
                [fid],
                remediation="Check that the whole compact token was copied, without quotes or line breaks.",
            )
            return out.build()
        decoded = DecodedToken.model_validate(raw.data["decoded"])
        return JwtChecker(raw.collected_at).check(decoded)

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        return JwtEvidenceBuilder(quarantine).build(report, raw)

    def instructions(self) -> str:
        return INSTRUCTIONS

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Hold a model's claim to the facts.

        A claim citing a fact that does not exist, or naming a flaw whose rule did not fire, is refuted.
        A claim about the signing secret cannot be checked, because the tool never tests the secret.
        A claim restating a rule that fired is verified. Anything else stays a hypothesis (``None``).
        """
        known = {fact.fact_id for fact in report.facts}
        if any(ref not in known for ref in claim.evidence_refs):
            return VerificationStatus.REFUTED
        text = f"{claim.title} {claim.reasoning}".lower()
        if any(phrase in text for phrase in SECRET_PHRASES):
            return VerificationStatus.UNVERIFIABLE
        fired = {finding.rule_id for finding in report.findings}
        matched = [rules for phrase, rules in CLAIM_RULES.items() if phrase in text]
        if not matched:
            return None
        held = all(fired & set(rules) for rules in matched)
        return VerificationStatus.VERIFIED if held else VerificationStatus.REFUTED
