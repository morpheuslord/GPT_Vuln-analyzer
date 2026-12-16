"""The ``jwt`` tool: passive, offline decoding and RFC 8725 checks."""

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
from gva.tools.jwt.decoder import JwtDecodeError, JwtDecoder, WeakSecretTester
from gva.tools.jwt.evidence import INSTRUCTIONS, JwtEvidenceBuilder
from gva.tools.jwt.models import DecodedToken, JwtInput, WeakSecretResult
from gva.tools.web_report import ReportBuilder

# Phrases a claim might use, mapped to the rule that must have fired for the claim to hold.
CLAIM_RULES = {
    "none": "JWT-ALG-NONE",
    "never expires": "JWT-EXP-MISSING",
    "no expiry": "JWT-EXP-MISSING",
    "weak secret": "JWT-HMAC-WEAK",
    "kid injection": "JWT-KID-INJECTION",
}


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
        token = inputs.token.get_secret_value()
        data: dict[str, Any]
        subject = "jwt:invalid"
        try:
            decoded = JwtDecoder().decode(token)
        except JwtDecodeError as exc:
            data = {"error": exc.code}
        else:
            weak = WeakSecretTester.from_file(inputs.wordlist, inputs.max_wordlist).test(token, decoded)
            data = {"decoded": decoded.model_dump(), "weak": weak.model_dump(), "error": None}
            subject = f"jwt:{decoded.fingerprint}"
        return RawObservation(tool="jwt", subject=subject, data=data, collected_at=datetime.now(UTC))

    def analyse(self, raw: RawObservation) -> DeterministicReport:
        if raw.data.get("error"):
            out = ReportBuilder("jwt", raw.subject, "jwt-decoder")
            fid = out.fact("jwt.decode_error", "jwt.structure", raw.data["error"])
            out.warn(f"the token could not be decoded: {raw.data['error']}")
            out.finding(
                "JWT-DECODE-ERROR", "RFC 7519 7.2", "Input is not a well-formed JWT", Severity.INFO, [fid],
                remediation="Check that the whole compact token was copied, without quotes or line breaks.",
            )
            return out.build()
        decoded = DecodedToken.model_validate(raw.data["decoded"])
        weak = WeakSecretResult.model_validate(raw.data["weak"])
        return JwtChecker(raw.collected_at).check(decoded, weak)

    def evidence_pack(
        self, report: DeterministicReport, raw: RawObservation, quarantine: Quarantine
    ) -> tuple[EvidencePack, list[DetFinding]]:
        return JwtEvidenceBuilder(quarantine).build(report, raw)

    def instructions(self) -> str:
        return INSTRUCTIONS

    def recheck(self, claim: Claim, report: DeterministicReport, raw: RawObservation) -> VerificationStatus | None:
        """Refute claims that cite unknown facts or assert a flaw no rule found; otherwise it stays a hypothesis."""
        known = {fact.fact_id for fact in report.facts}
        if any(ref not in known for ref in claim.evidence_refs):
            return VerificationStatus.REFUTED
        fired = {finding.rule_id for finding in report.findings}
        text = f"{claim.title} {claim.reasoning}".lower()
        for phrase, rule in CLAIM_RULES.items():
            if phrase in text and rule not in fired and phrase != "none":
                return VerificationStatus.REFUTED
        if "alg none" in text or "alg: none" in text or "'none' algorithm" in text:
            return VerificationStatus.VERIFIED if "JWT-ALG-NONE" in fired else VerificationStatus.REFUTED
        return None
