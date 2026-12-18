"""Mail authentication checks: DMARC (RFC 7489), DKIM (RFC 6376, 8301) and MTA-STS (RFC 8461)."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from gva.core.evidence import Severity
from gva.tools.dns.checks import Check, Emitter
from gva.tools.dns.observation import DnsObservation, MtaStsPolicy

_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}


def small_int(text: str, max_digits: int = 12) -> int | None:
    """A plain ASCII number, or ``None``. Refuses other scripts' digits and absurd lengths (TXT is hostile)."""
    text = text.strip()
    if not text or len(text) > max_digits or not (text.isascii() and text.isdigit()):
        return None
    return int(text)


def parse_tags(text: str) -> dict[str, str]:
    """Split ``a=b; c=d`` into a lowercase-keyed dict. Later duplicates do not override the first."""
    tags: dict[str, str] = {}
    for part in text.split(";"):
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if sep and key and key not in tags:
            tags[key] = value.strip()
    return tags


class DmarcCheck(Check):
    """Policy strength and report-destination hygiene. ``p=none`` is monitoring, never a vulnerability."""

    SRC = "RFC 7489"
    MAX_DESTINATIONS = 10

    @staticmethod
    def is_dmarc(text: str) -> bool:
        return text.strip().lower().replace(" ", "").startswith("v=dmarc1")

    @classmethod
    def destinations(cls, tags: dict[str, str]) -> list[str]:
        """Domains of every mailto: report address in rua and ruf, capped."""
        found: list[str] = []
        for tag in ("rua", "ruf"):
            for item in tags.get(tag, "").split(","):
                item = item.strip()
                if item.lower().startswith("mailto:"):
                    address = item[7:].split("!")[0]
                    domain = address.rpartition("@")[2].strip().lower().rstrip(".")
                    if domain and domain not in found:
                        found.append(domain)
        return found[: cls.MAX_DESTINATIONS]

    @classmethod
    def external_domains(cls, text: str, domain: str) -> list[str]:
        """Report destinations outside ``domain`` that need a ``_report._dmarc`` authorisation record."""
        return [d for d in cls.destinations(parse_tags(text)) if d != domain and not d.endswith("." + domain)]

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        if obs.dmarc_status in {"timeout", "servfail", "refused", "error"}:
            obs.warnings.append("DMARC query failed, DMARC not evaluated")
            return
        records = [r for r in obs.dmarc_records if self.is_dmarc(r)]
        mail = bool(obs.of("MX"))
        if not records:
            ref = out.fact("dns:dmarc", "dns_dmarc", {"present": False}, "dns")
            out.finding(
                "GVA-DNS-DMARC-001",
                self.SRC,
                "No DMARC record",
                Severity.MEDIUM if mail else Severity.LOW,
                [ref],
                remediation="Publish _dmarc TXT with v=DMARC1; p=quarantine (or reject) and a rua address.",
            )
            return
        tags = parse_tags(records[0])
        policy = tags.get("p", "").lower()
        sub = tags.get("sp", "").lower()
        pct = small_int(tags.get("pct", "100"))
        pct = pct if pct is not None and pct <= 100 else None
        value: dict[str, Any] = {
            "present": True, "record_count": len(records), "p": policy, "sp": sub or None,
            "pct": pct, "rua": "rua" in tags, "ruf": "ruf" in tags, "tags": sorted(tags)[:20],
        }  # fmt: skip
        ref = out.fact("dns:dmarc", "dns_dmarc", value, "dns", raw=True)
        if len(records) > 1:
            out.finding(
                "GVA-DNS-DMARC-007",
                self.SRC,
                "Multiple DMARC records",
                Severity.MEDIUM,
                [ref],
                "Receivers ignore DMARC when more than one record exists.",
                "Keep exactly one record.",
            )
        if policy not in _POLICY_RANK:
            out.finding(
                "GVA-DNS-DMARC-008",
                self.SRC,
                "DMARC policy tag missing or invalid",
                Severity.MEDIUM,
                [ref],
                "p must be none, quarantine or reject.",
            )
            return
        if policy == "none":
            out.finding(
                "GVA-DNS-DMARC-002",
                self.SRC,
                "DMARC is in monitoring mode (p=none)",
                Severity.INFO,
                [ref],
                "Nothing is enforced yet. This is a monitoring state, not by itself a vulnerability.",
                "Move to quarantine then reject once reports look clean.",
            )
        if policy != "none" and pct is not None and pct < 100:
            out.finding(
                "GVA-DNS-DMARC-003",
                self.SRC,
                "DMARC applies to only part of the mail",
                Severity.LOW,
                [ref],
                f"pct={pct}: the remaining mail is treated as p=none.",
            )
        if sub in _POLICY_RANK and _POLICY_RANK[sub] < _POLICY_RANK[policy]:
            out.finding(
                "GVA-DNS-DMARC-004",
                self.SRC,
                "Subdomain policy weaker than domain policy",
                Severity.LOW,
                [ref],
                f"sp={sub} is weaker than p={policy}.",
            )
        if "rua" not in tags:
            out.finding(
                "GVA-DNS-DMARC-005",
                self.SRC,
                "DMARC has no aggregate report address",
                Severity.LOW,
                [ref],
                remediation="Add rua=mailto:... so failures become visible.",
            )
        # Only a lookup that answered counts; a failed one (None) proves nothing either way.
        external = self.external_domains(records[0], obs.domain)
        unauthorised = [d for d in external if obs.dmarc_external.get(d, False) is False]
        if unauthorised:
            out.finding(
                "GVA-DNS-DMARC-006",
                self.SRC,
                "External DMARC report destination is not authorised",
                Severity.MEDIUM,
                [ref],
                f"{len(unauthorised)} outside domain(s) lack a <domain>._report._dmarc record, so reports will be "
                "dropped or are being sent without the receiver's consent.",
                confidence=0.9,
            )


class DkimKey:
    """Reads the RSA key size out of a DKIM ``p=`` value without any crypto library."""

    @staticmethod
    def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
        if pos + 2 > len(data):
            raise ValueError("short DER")
        tag, first = data[pos], data[pos + 1]
        pos += 2
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or count > 4 or pos + count > len(data):
                raise ValueError("bad DER length")
            first = int.from_bytes(data[pos : pos + count], "big")
            pos += count
        if pos + first > len(data):
            raise ValueError("DER overruns input")
        return tag, pos, pos + first

    @classmethod
    def rsa_bits(cls, der: bytes) -> int:
        """Bit length of the modulus in an SPKI or bare PKCS#1 public key."""
        tag, start, _ = cls._tlv(der, 0)
        if tag != 0x30:
            raise ValueError("not a DER sequence")
        tag, s, e = cls._tlv(der, start)
        if tag == 0x30:  # SubjectPublicKeyInfo: algorithm, then a BIT STRING holding PKCS#1
            tag, s, e = cls._tlv(der, e)
            if tag != 0x03:
                raise ValueError("no bit string")
            inner = der[s + 1 : e]
            tag, start, _ = cls._tlv(inner, 0)
            if tag != 0x30:
                raise ValueError("no inner sequence")
            tag, s, e = cls._tlv(inner, start)
            body = inner
        else:
            body = der
        if tag != 0x02:
            raise ValueError("no modulus")
        return int.from_bytes(body[s:e], "big").bit_length()

    @classmethod
    def decode(cls, p: str) -> bytes:
        return base64.b64decode(re.sub(r"\s+", "", p), validate=True)


class DkimCheck(Check):
    """Key strength and flags of every selector that answered (RFC 8301)."""

    SRC = "RFC 8301"
    COMMON_SELECTORS = (
        "default", "google", "selector1", "selector2", "k1", "k2", "mandrill", "mail",
        "dkim", "s1", "s2", "smtp", "mxvault", "everlytickey1",
    )  # fmt: skip

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        if obs.dkim_probed and not obs.dkim:
            ref = out.fact("dns:dkim", "dns_dkim", {"found": [], "probed": len(obs.dkim_probed)}, "dns")
            out.finding(
                "GVA-DNS-DKIM-006",
                self.SRC,
                "No DKIM selector found among those probed",
                Severity.INFO,
                [ref],
                "Selectors cannot be listed in DNS, so this only means the probed names are unused.",
            )
        for selector, texts in obs.dkim.items():
            self._one(selector, texts, obs.domain, out)

    def _one(self, selector: str, texts: list[str], domain: str, out: Emitter) -> None:
        subject = f"{selector}._domainkey.{domain}"
        tags = parse_tags(texts[0]) if texts else {}
        key_type = tags.get("k", "rsa").lower()
        bits: int | None = None
        problem = ""
        p = tags.get("p", "")
        if p:
            try:
                der = DkimKey.decode(p)
                if key_type == "rsa":
                    bits = DkimKey.rsa_bits(der)
                elif key_type == "ed25519" and len(der) != 32:
                    problem = "ed25519 key is not 32 bytes"
            except (ValueError, binascii.Error) as exc:
                problem = str(exc)[:60] or "undecodable key"
        ref = out.fact(f"dns:dkim:{selector}", "dns_dkim", {
            "selector": selector, "key_type": key_type, "key_bits": bits, "revoked": not p,
            "hash": tags.get("h"), "testing": "y" in tags.get("t", "").lower().split(":"),
            "invalid": problem or None,
        }, "dns", subject=subject, raw=True)  # fmt: skip
        if not p:
            out.finding(
                "GVA-DNS-DKIM-005", self.SRC, "DKIM key revoked (empty p=)", Severity.INFO, [ref], subject=subject
            )
            return
        if problem:
            out.finding(
                "GVA-DNS-DKIM-007", self.SRC, "DKIM key cannot be parsed", Severity.LOW, [ref], problem, subject=subject
            )
            return
        if bits is not None and bits < 1024:
            out.finding(
                "GVA-DNS-DKIM-001",
                self.SRC,
                f"DKIM key is only {bits} bits",
                Severity.HIGH,
                [ref],
                "Keys under 1024 bits can be factored.",
                "Rotate to a 2048-bit key.",
                subject=subject,
            )
        elif bits is not None and bits < 2048:
            out.finding(
                "GVA-DNS-DKIM-002",
                self.SRC,
                f"DKIM key is {bits} bits (below 2048)",
                Severity.LOW,
                [ref],
                remediation="Rotate to a 2048-bit key.",
                subject=subject,
            )
        if "sha1" in tags.get("h", "").lower().split(":"):
            out.finding(
                "GVA-DNS-DKIM-003",
                self.SRC,
                "DKIM key allows rsa-sha1",
                Severity.MEDIUM,
                [ref],
                "RFC 8301 forbids signing or verifying with SHA-1.",
                "Remove h=sha1.",
                subject=subject,
            )
        if "y" in tags.get("t", "").lower().split(":"):
            out.finding(
                "GVA-DNS-DKIM-004",
                self.SRC,
                "DKIM key is in testing mode (t=y)",
                Severity.LOW,
                [ref],
                "Verifiers may ignore failures while t=y is set.",
                subject=subject,
            )


class MtaStsCheck(Check):
    """MTA-STS TXT record and policy file (RFC 8461)."""

    SRC = "RFC 8461"

    def run(self, obs: DnsObservation, out: Emitter) -> None:
        if not obs.mta_sts_checked:
            return
        mx = obs.of("MX")
        txt = [t for t in obs.mta_sts_txt if t.lower().replace(" ", "").startswith("v=stsv1")]
        if not txt:
            if mx:
                ref = out.fact("dns:mtasts", "dns_mtasts", {"present": False}, "dns")
                out.finding(
                    "GVA-DNS-MTASTS-005",
                    self.SRC,
                    "MTA-STS is not configured",
                    Severity.INFO,
                    [ref],
                    "Inbound SMTP can be downgraded to cleartext by an active attacker.",
                )
            return
        policy = obs.mta_sts_policy or MtaStsPolicy(error="not fetched")
        if policy.skipped:
            out.fact("dns:mtasts", "dns_mtasts", {"present": True, "policy_fetched": False}, "dns", raw=True)
            return
        parsed = self._parse_policy(policy.text or "")
        ref = out.fact("dns:mtasts", "dns_mtasts", {
            "present": True, "policy_status": policy.status, "mode": parsed.get("mode"),
            "max_age": parsed.get("max_age"), "mx": parsed.get("mx", [])[:20], "error": policy.error,
        }, "dns", raw=bool(policy.text))  # fmt: skip
        if policy.text:
            out.fact("dns:mtasts:policy", "dns_mtasts_policy", {"bytes": len(policy.text)}, "https", raw=True)
        if policy.error or policy.status != 200 or not policy.text:
            out.finding(
                "GVA-DNS-MTASTS-001",
                self.SRC,
                "MTA-STS policy cannot be fetched",
                Severity.MEDIUM,
                [ref],
                f"The TXT record exists but the policy file failed ({policy.error or policy.status}).",
            )
            return
        content_type = (policy.content_type or "").split(";")[0].strip().lower()
        if (
            parsed.get("version") != "STSv1"
            or "mode" not in parsed
            or "max_age" not in parsed
            or content_type != "text/plain"
        ):
            out.finding(
                "GVA-DNS-MTASTS-006",
                self.SRC,
                "MTA-STS policy is malformed",
                Severity.LOW,
                [ref],
                "version, mode and max_age are required and the content type must be text/plain.",
            )
        mode = parsed.get("mode")
        if mode in {"testing", "none"}:
            out.finding(
                "GVA-DNS-MTASTS-002",
                self.SRC,
                f"MTA-STS mode is {mode}",
                Severity.LOW,
                [ref],
                "Senders do not enforce TLS in this mode.",
                "Use mode: enforce once verified.",
            )
        max_age = parsed.get("max_age")
        if isinstance(max_age, int) and max_age < 86400:
            out.finding("GVA-DNS-MTASTS-003", self.SRC, "MTA-STS max_age under one day", Severity.LOW, [ref])
        patterns = parsed.get("mx", [])
        mismatched = [m for m in mx if not any(self._matches(p, self._host(m)) for p in patterns)]
        if patterns and mismatched:
            out.finding(
                "GVA-DNS-MTASTS-004",
                self.SRC,
                "MX host not covered by the MTA-STS policy",
                Severity.MEDIUM,
                [ref],
                f"{len(mismatched)} MX host(s) do not match any mx: line, so enforcing senders would fail to deliver.",
            )

    @staticmethod
    def _host(mx_record: str) -> str:
        return mx_record.split()[-1].lower().rstrip(".")

    @staticmethod
    def _matches(pattern: str, host: str) -> bool:
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            return host.endswith(pattern[1:]) and host.count(".") == pattern.count(".")
        return pattern == host

    @staticmethod
    def _parse_policy(text: str) -> dict[str, Any]:
        parsed: dict[str, Any] = {"mx": []}
        for line in text.replace("\r", "").split("\n")[:200]:
            key, sep, value = line.partition(":")
            key, value = key.strip().lower(), value.strip()
            if not sep:
                continue
            if key == "mx":
                parsed["mx"].append(value)
            elif key == "max_age":
                age = small_int(value, 10)
                if age is not None:  # an unreadable max_age is left out, so the policy reads as malformed
                    parsed["max_age"] = age
            elif key in {"version", "mode"} and key not in parsed:
                parsed[key] = value
        return parsed
