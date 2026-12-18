"""Adapter for testssl.sh, which stays an external GPL-2.0 process: we run it and read its JSON, nothing more."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import shutil
import signal
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gva.errors import GVAError
from gva.tools.tls.models import PROTOCOLS, CertInfo, CipherEntry, TlsObservation, VulnResult

MAX_JSON_BYTES = 20_000_000
MAX_ENTRIES = 5_000
MAX_TEXT = 300
INSTALL_HINT = (
    "install testssl.sh (https://testssl.sh) and put it on PATH, set GVA_TESTSSL to its path, "
    "or use the gva Docker container image, which bundles it"
)

_PROTOCOL_IDS = {
    "SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLSv1.0", "TLS1_1": "TLSv1.1", "TLS1_2": "TLSv1.2",
    "TLS1_3": "TLSv1.3",
}  # fmt: skip
_CIPHER_ID = re.compile(r"^cipher-(ssl2|ssl3|tls1_3|tls1_2|tls1_1|tls1_0|tls1)_x[0-9a-fA-F]+$")
_CIPHER_PROTOCOL = {
    "ssl2": "SSLv2", "ssl3": "SSLv3", "tls1": "TLSv1.0", "tls1_0": "TLSv1.0", "tls1_1": "TLSv1.1", "tls1_2": "TLSv1.2",
    "tls1_3": "TLSv1.3",
}  # fmt: skip
# testssl id -> the name GVA uses for the vulnerability.
_VULN_IDS = {
    "heartbleed": "HEARTBLEED", "CCS": "CCS_INJECTION", "ticketbleed": "TICKETBLEED", "ROBOT": "ROBOT",
    "secure_renego": "INSECURE_RENEGOTIATION", "secure_client_renego": "CLIENT_RENEGOTIATION", "CRIME_TLS": "CRIME",
    "BREACH": "BREACH", "POODLE_SSL": "POODLE", "SWEET32": "SWEET32", "FREAK": "FREAK", "DROWN": "DROWN",
    "LOGJAM": "LOGJAM", "BEAST": "BEAST", "LUCKY13": "LUCKY13", "RC4": "RC4",
}  # fmt: skip
_NOT_RUN = re.compile(r"not tested|test failed|check failed|couldn't|could not|n/a|skipped", re.I)


class TestsslError(GVAError):
    """testssl.sh could not be run or produced nothing usable."""

    __test__ = False


class TestsslRunner:
    """Finds and runs testssl.sh without a shell, with a timeout and a private temp directory."""

    __test__ = False

    def __init__(self, path: Path | None = None) -> None:
        self.explicit = path

    def locate(self) -> Path | None:
        """Explicit path first, then GVA_TESTSSL, then PATH. Directories and non-executables are skipped."""
        candidates: list[str | Path | None] = [self.explicit, os.environ.get("GVA_TESTSSL")]
        candidates += [shutil.which("testssl.sh"), shutil.which("testssl")]
        for candidate in candidates:
            if not candidate:
                continue
            path = Path(candidate)
            if path.is_file() and os.access(path, os.X_OK):
                return path
        return None

    async def run(
        self, host: str, port: int, timeout: int, starttls: str | None = None, ip: str | None = None
    ) -> list[Any]:
        """Run one scan and return testssl's parsed JSON. ``ip`` pins the scan to an address the scope allowed."""
        path = self.locate()
        if path is None:
            raise TestsslError(f"testssl.sh not found; {INSTALL_HINT}")
        if host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", host):
            raise TestsslError("refusing to pass that host name to testssl.sh")
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        with tempfile.TemporaryDirectory(prefix="gva-testssl-") as tmp:
            out = Path(tmp) / "result.json"
            argv = [str(path), "--jsonfile", str(out), "--warnings", "off", "--color", "0", "--quiet"]
            if starttls:
                argv += ["--starttls", starttls]
            if ip:
                argv += ["--ip", str(ipaddress.ip_address(ip))]
            argv.append(target)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "LC_ALL": "C"}
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
            try:
                await asyncio.wait_for(proc.wait(), timeout)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                await proc.wait()
                raise TestsslError(f"testssl.sh did not finish within {timeout}s") from None
            if not out.is_file():
                raise TestsslError(f"testssl.sh exited with {proc.returncode} and wrote no JSON")
            if out.stat().st_size > MAX_JSON_BYTES:
                raise TestsslError("testssl.sh output is unreasonably large")
            try:
                data = json.loads(out.read_text("utf-8", "replace"))
            except ValueError as exc:
                raise TestsslError("testssl.sh wrote JSON that could not be read") from exc
        if not isinstance(data, list):
            raise TestsslError("testssl.sh JSON is not a list of findings")
        return data


class TestsslParser:
    """Turns testssl's flat finding list into an engine-neutral ``TlsObservation``. Tolerates anything odd."""

    __test__ = False

    def parse(self, entries: Any) -> TlsObservation:
        obs = TlsObservation(engine="testssl")
        items: dict[str, dict[str, str]] = {}
        for entry in entries[:MAX_ENTRIES] if isinstance(entries, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            clean = {k: str(entry.get(k, ""))[:MAX_TEXT] for k in ("id", "severity", "finding")}
            items.setdefault(clean["id"], clean)  # first one wins; duplicates are noise
            if len(obs.raw_findings) < 500:
                obs.raw_findings.append(clean)
        for pid, name in _PROTOCOL_IDS.items():
            obs.protocols[name] = self._offered(items[pid]["finding"]) if pid in items else None
            if pid not in items:
                obs.skipped.append(f"protocol {name}: testssl.sh did not report it")
        for entry in items.values():
            self._cipher(obs, entry)
        for tid, name in _VULN_IDS.items():
            if tid in items:
                obs.vulnerabilities[name] = self._vuln(items[tid])
                if obs.vulnerabilities[name].vulnerable is None:
                    obs.skipped.append(f"{name}: testssl.sh could not run the check")
            else:
                obs.vulnerabilities[name] = VulnResult()
                obs.skipped.append(f"{name}: testssl.sh did not report it")
        obs.certificate = self._certificate(items)
        if "OCSP_stapling" in items:
            obs.ocsp_stapling = self._offered(items["OCSP_stapling"]["finding"])
        else:
            obs.skipped.append("OCSP stapling: testssl.sh did not report it")
        self._hsts(obs, items.get("HSTS"))
        order = items.get("cipher_order") or items.get("cipherorder")
        if order:
            obs.server_cipher_order = "not a cipher order" not in order["finding"].lower()
        if "version" in items:
            obs.engine_version = items["version"]["finding"][:40]
        return obs

    @staticmethod
    def _offered(text: str) -> bool | None:
        low = text.lower().strip()
        if low.startswith("not offered") or low.startswith("not supported") or low == "no":
            return False
        if low.startswith("offered") or low.startswith("supported") or low == "yes":
            return True
        return None

    @staticmethod
    def _cipher(obs: TlsObservation, entry: dict[str, str]) -> None:
        match = _CIPHER_ID.match(entry["id"])
        if not match:
            return
        tokens = entry["finding"].split()
        if len(tokens) < 3:
            return
        # The key size sits just before the IANA name, which is the last column.
        bits = int(tokens[-2]) if len(tokens) > 4 and tokens[-2].isdigit() else None
        fs = any(t.upper().startswith(("ECDH", "DH")) for t in tokens[3:5])
        proto = _CIPHER_PROTOCOL[match.group(1)]
        obs.ciphers.setdefault(proto, []).append(CipherEntry(name=tokens[2], bits=bits, forward_secrecy=fs))

    @staticmethod
    def _vuln(entry: dict[str, str]) -> VulnResult:
        text, sev = entry["finding"], entry["severity"].upper()
        low = text.lower()
        if _NOT_RUN.search(low) or sev in {"WARN", "FATAL", "DEBUG"}:
            return VulnResult(vulnerable=None, detail=text)
        if "not vulnerable" in low or sev == "OK" or low.startswith(("no ", "supported")):
            return VulnResult(vulnerable=False, detail=text)
        if sev in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} or low.startswith("vulnerable"):
            return VulnResult(vulnerable=True, detail=text)
        return VulnResult(vulnerable=None, detail=text)

    def _certificate(self, items: dict[str, dict[str, str]]) -> CertInfo | None:
        if not any(key.startswith("cert_") for key in items):
            return None

        def text(key: str) -> str | None:
            return items[key]["finding"] if key in items else None

        cert = CertInfo(subject_cn=text("cert_commonName"), issuer=text("cert_caIssuers"))
        sans = text("cert_subjectAltName")
        if sans:
            names = sans.replace(",", " ").split()
            cert.sans = [s.removeprefix("DNS:").removeprefix("IP Address:") for s in names][:200]
        cert.not_before = self._date(text("cert_notBefore"))
        cert.not_after = self._date(text("cert_notAfter"))
        key = text("cert_keySize")
        if key and (m := re.search(r"(RSA|ECDSA|EC|DSA|Ed25519|Ed448)\D*?(\d+)\s*bits", key, re.I)):
            cert.key_type, cert.key_bits = m.group(1).upper(), int(m.group(2))
        cert.sig_alg = text("cert_signatureAlgorithm")
        chain = text("cert_chain_of_trust")
        if chain is not None:
            cert.chain_trusted = chain.lower().startswith(("passed", "ok"))
            if not cert.chain_trusted:
                cert.chain_issues.append(chain[:MAX_TEXT])
        trust = text("cert_trust")
        if trust is not None:
            cert.hostname_match = "does not match" not in trust.lower() and not trust.lower().startswith("no")
        return cert

    @staticmethod
    def _date(value: str | None) -> datetime | None:
        if not value:
            return None
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            with contextlib.suppress(ValueError):
                return datetime.strptime(value.strip()[:19], fmt).replace(tzinfo=UTC)
        return None

    @staticmethod
    def _hsts(obs: TlsObservation, entry: dict[str, str] | None) -> None:
        if entry is None:
            obs.skipped.append("HSTS: testssl.sh did not report it")
            return
        text = entry["finding"].lower()
        if text.startswith("not offered"):
            obs.hsts_max_age, obs.hsts_include_subdomains, obs.hsts_preload = 0, False, False
            return
        match = re.search(r"=\s*(\d+)\s*s", text)
        obs.hsts_max_age = int(match.group(1)) if match else None
        obs.hsts_include_subdomains = "includesubdomains" in text
        obs.hsts_preload = "preload" in text


__all__ = ["PROTOCOLS", "TestsslError", "TestsslParser", "TestsslRunner"]
