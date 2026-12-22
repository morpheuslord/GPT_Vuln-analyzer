"""The built-in TLS prober: Python's ``ssl`` plus ``cryptography``, used when testssl.sh is not installed.

It is honest about its limits. Anything it cannot test goes into ``TlsObservation.skipped``
instead of being reported as passing. TLS 1.2 and 1.3 are tested with full handshakes, which
never go below TLS 1.2. TLS 1.0 and 1.1 are tested by sending one ClientHello and reading the
server's answer (see ``hello.py``), because a modern local OpenSSL refuses those versions
itself and a failed handshake would say nothing about the server (the false negative OWASP
warns about).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import ssl
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from gva.tools.tls.hello import AnswerReader, HelloError, client_hello
from gva.tools.tls.models import CertInfo, CipherEntry, TlsObservation, VulnResult
from gva.tools.tls.profiles import MozillaProfile

if TYPE_CHECKING:
    from gva.core.progress import ProgressReporter, ProgressTask

# What the probing thread tells the event loop: (kind, task or message, number or item).
ProbeEvent = tuple[str, str, Any]

# Older suites worth knowing about even though no profile allows them.
LEGACY_SUITES = ("AES128-SHA", "DES-CBC3-SHA", "RC4-SHA", "NULL-SHA")
# Versions tested with a full handshake through the local OpenSSL.
HANDSHAKE_VERSIONS = (
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
)
# Versions tested with a single ClientHello (hello.py), never a handshake.
HELLO_VERSIONS = ("TLSv1.1", "TLSv1.0")
NEEDS_TESTSSL = (
    "SSLv2", "SSLv3", "OCSP stapling status", "Heartbleed", "ROBOT", "Logjam and DH parameter size", "POODLE", "FREAK",
    "DROWN", "BEAST", "CRIME and TLS compression", "BREACH", "secure renegotiation", "LUCKY13", "ticketbleed",
    "CCS injection", "server cipher order", "TLS 1.3 suites other than the negotiated one",
)  # fmt: skip
UNTESTED_VULNS = (
    "HEARTBLEED", "ROBOT", "LOGJAM", "POODLE", "FREAK", "DROWN", "BEAST", "CRIME", "BREACH", "LUCKY13",
    "INSECURE_RENEGOTIATION", "CLIENT_RENEGOTIATION", "CCS_INJECTION", "TICKETBLEED",
)  # fmt: skip
LOCAL_REFUSAL = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")


class LocalRefusal(Exception):
    """The local OpenSSL will not build or run this probe, so nothing was learned about the server."""


class BuiltinProber:
    """Probes one endpoint with at most ``MAX_CONNECTIONS`` handshakes."""

    MAX_CONNECTIONS = 40
    HEADER_LIMIT = 16_384

    def __init__(self, profile: MozillaProfile, timeout: float = 10.0, *, legacy_protocols: bool = True) -> None:
        self.profile = profile
        self.timeout = timeout
        self.legacy_protocols = legacy_protocols
        self._connections = 0
        self._port = 443
        self._notify: Callable[[ProbeEvent], None] | None = None

    async def probe(
        self, host: str, port: int, ips: list[str], *, progress: ProgressReporter | None = None
    ) -> TlsObservation:
        """Run the blocking probes in a worker thread. Connects to a vetted IP, never re-resolving ``host``.

        With ``progress``, each phase and handshake is reported as it happens. The probes are
        the same either way.
        """
        ip = ips[0] if ips else host
        if progress is None or not progress.enabled:
            return await asyncio.to_thread(self._probe, host, port, ip)
        loop = asyncio.get_running_loop()
        events: asyncio.Queue[ProbeEvent | None] = asyncio.Queue()

        def notify(event: ProbeEvent) -> None:
            with contextlib.suppress(RuntimeError):  # the loop is gone; nobody is listening any more
                loop.call_soon_threadsafe(events.put_nowait, event)

        self._notify = notify
        worker = asyncio.ensure_future(asyncio.to_thread(self._probe, host, port, ip))
        worker.add_done_callback(lambda _done: events.put_nowait(None))
        tasks: dict[str, ProgressTask] = {}
        try:
            while (event := await events.get()) is not None:
                await self._report(progress, tasks, event)
        finally:
            self._notify = None
            for task in tasks.values():
                await task.done()
        return await worker

    @staticmethod
    async def _report(progress: ProgressReporter, tasks: dict[str, ProgressTask], event: ProbeEvent) -> None:
        kind, name, value = event
        if kind == "stage":
            await progress.stage(name)
        elif kind == "warning":
            await progress.warning(name)
        elif kind == "task":
            tasks[name] = progress.task(name, total=value, unit="handshakes")
            await tasks[name].start()
        elif kind == "advance" and name in tasks:
            await tasks[name].advance(item=value)
        elif kind == "done" and name in tasks:
            await tasks[name].done()

    def _emit(self, kind: str, name: str, value: Any = None) -> None:
        """Tell the event loop about a phase or handshake; a no-op without a progress reporter."""
        if self._notify is not None:
            self._notify((kind, name, value))

    # ------------------------------------------------------------- plumbing

    def _context(self, version: ssl.TLSVersion | None, ciphers: str, verify: bool = False) -> ssl.SSLContext:
        """Build a client context pinned to one version. Raises ``LocalRefusal`` if OpenSSL will not."""
        try:
            ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            if not verify:
                ctx.verify_mode = ssl.CERT_NONE
            # Never below TLS 1.2: older versions are only ever probed with a bare ClientHello.
            ctx.minimum_version = version or ssl.TLSVersion.TLSv1_2
            if version is not None:
                ctx.maximum_version = version
            ctx.set_ciphers(ciphers)
        except (ValueError, ssl.SSLError) as exc:
            raise LocalRefusal(str(exc)) from exc
        return ctx

    def _open(self, ip: str) -> socket.socket:
        """A TCP connection to the vetted address, counted against the connection budget."""
        if self._connections >= self.MAX_CONNECTIONS:
            raise LocalRefusal(f"the {self.MAX_CONNECTIONS}-connection budget is used up")
        self._connections += 1
        return socket.create_connection((ip, self._port), timeout=self.timeout)

    def _connect(self, ctx: ssl.SSLContext, host: str, ip: str) -> ssl.SSLSocket:
        raw = self._open(ip)
        try:
            name = None if self._is_ip(host) else host
            return ctx.wrap_socket(raw, server_hostname=name)
        except BaseException:
            raw.close()
            raise

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True

    # ---------------------------------------------------------------- probe

    def _probe(self, host: str, port: int, ip: str) -> TlsObservation:
        self._port, self._connections = port, 0
        obs = TlsObservation(engine="builtin", engine_version=f"python-ssl/{ssl.OPENSSL_VERSION}")
        obs.skipped = [f"{check}: requires testssl.sh" for check in NEEDS_TESTSSL]
        obs.protocols.update({"SSLv2": None, "SSLv3": None})
        obs.vulnerabilities = {name: VulnResult() for name in UNTESTED_VULNS}
        leaf_der: bytes | None = None
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        legacy = HELLO_VERSIONS if self.legacy_protocols else ()
        total = len(HANDSHAKE_VERSIONS) + len(legacy)
        self._emit("stage", f"tls: testing {total} protocol versions on {target}")
        self._emit("task", "TLS protocols", total)
        for name, version in HANDSHAKE_VERSIONS:
            offered, der = self._protocol(obs, name, version, host, ip)
            obs.protocols[name] = offered
            leaf_der = leaf_der or der
            self._emit("advance", "TLS protocols", f"{name} on {target}")
        for name in legacy:
            offered, der = self._hello(obs, name, host, ip)
            obs.protocols[name] = offered
            leaf_der = leaf_der or der
            self._emit("advance", "TLS protocols", f"{name} on {target}")
        if not self.legacy_protocols:
            obs.protocols.update(dict.fromkeys(HELLO_VERSIONS))
            obs.skipped.extend(f"protocol {name}: legacy protocol probing is turned off" for name in HELLO_VERSIONS)
        self._emit("done", "TLS protocols")
        if all(v is None for v in obs.protocols.values()):
            obs.skipped.append("connection: nothing could be negotiated with the server")
            self._emit("warning", f"tls: nothing could be negotiated with {target}")
            return obs
        if leaf_der:
            obs.certificate = self._certificate(leaf_der)
            self._emit("stage", f"tls: verifying the certificate chain of {target}")
            self._verify_chain(obs, host, ip)
        if obs.protocols.get("TLSv1.2"):
            self._suites(obs, host, ip)
        self._emit("stage", f"tls: checking HSTS on {target}")
        self._hsts(obs, host, ip)
        return obs

    def _protocol(
        self, obs: TlsObservation, name: str, version: ssl.TLSVersion, host: str, ip: str
    ) -> tuple[bool | None, bytes | None]:
        try:
            ctx = self._context(version, "DEFAULT:@SECLEVEL=0")
            with self._connect(ctx, host, ip) as sock:
                cipher = sock.cipher()
                if name == "TLSv1.3" and cipher:
                    obs.ciphers["TLSv1.3"] = [CipherEntry(name=cipher[0], bits=cipher[2], forward_secrecy=True)]
                return True, sock.getpeercert(binary_form=True)
        except LocalRefusal as exc:
            obs.skipped.append(f"protocol {name}: the local OpenSSL cannot test it ({exc})")
            return None, None
        except ssl.SSLError as exc:
            reason = getattr(exc, "reason", "") or str(exc)
            if any(tag in reason.upper() for tag in LOCAL_REFUSAL):
                obs.skipped.append(
                    f"protocol {name}: a failed handshake cannot be told apart from the local OpenSSL refusing it"
                )
                return None, None
            return False, None
        except ConnectionResetError:
            # Servers often reset on a version they do not speak.
            return False, None
        except (OSError, TimeoutError) as exc:
            obs.skipped.append(f"protocol {name}: the connection failed ({type(exc).__name__})")
            self._emit("warning", f"tls: {name} handshake failed to connect ({type(exc).__name__})")
            return None, None

    def _hello(self, obs: TlsObservation, name: str, host: str, ip: str) -> tuple[bool | None, bytes | None]:
        """Send one ``name`` ClientHello and read the answer. No handshake is completed."""
        reader = AnswerReader(name)
        try:
            with self._open(ip) as sock:
                sock.sendall(client_hello(name, None if self._is_ip(host) else host))
                while True:
                    data = sock.recv(16_384)
                    answer = reader.feed(data) if data else reader.finish()
                    if answer is not None or not data:
                        break
        except LocalRefusal as exc:
            obs.skipped.append(f"protocol {name}: not tested ({exc})")
            return None, None
        except HelloError as exc:
            obs.skipped.append(f"protocol {name}: {exc}")
            return None, None
        except ConnectionResetError:
            answer = reader.finish()
            if answer is None:
                obs.skipped.append(f"protocol {name}: the server reset the connection without answering")
                return None, None
        except (OSError, TimeoutError) as exc:
            obs.skipped.append(f"protocol {name}: the connection failed ({type(exc).__name__})")
            self._emit("warning", f"tls: {name} ClientHello failed to connect ({type(exc).__name__})")
            return None, None
        if answer is None:
            obs.skipped.append(f"protocol {name}: the server closed the connection without answering")
            return None, None
        return answer.offered, answer.certificate

    def _suites(self, obs: TlsObservation, host: str, ip: str) -> None:
        accepted: list[CipherEntry] = []
        missing: list[str] = []
        rejected: set[str] = set()
        suites = list(dict.fromkeys((*self.profile.tls12_ciphers, *LEGACY_SUITES)))
        self._emit("stage", f"tls: testing {len(suites)} TLS 1.2 cipher suites")
        self._emit("task", "TLS 1.2 suites", len(suites))
        for suite in suites:
            try:
                ctx = self._context(ssl.TLSVersion.TLSv1_2, f"{suite}:@SECLEVEL=0")
                with self._connect(ctx, host, ip) as sock:
                    cipher = sock.cipher()
                    accepted.append(
                        CipherEntry(name=suite, bits=cipher[2] if cipher else None, forward_secrecy="DHE" in suite)
                    )
            except LocalRefusal:
                missing.append(suite)
            except (ssl.SSLError, OSError, TimeoutError):
                rejected.add(suite)
            self._emit("advance", "TLS 1.2 suites", suite)
        self._emit("done", "TLS 1.2 suites")
        obs.ciphers["TLSv1.2"] = accepted
        if missing:
            obs.skipped.append(
                f"{len(missing)} suites the local OpenSSL does not provide were not tested: {', '.join(missing)}"
            )
        obs.skipped.append("TLS 1.2 suites outside the profile and the short legacy list were not enumerated")
        if any("DES-CBC3" in c.name for c in accepted):
            obs.vulnerabilities["SWEET32"] = VulnResult(vulnerable=True, detail="a 3DES suite is accepted")
        elif "DES-CBC3-SHA" in rejected:
            obs.vulnerabilities["SWEET32"] = VulnResult(vulnerable=False, detail="DES-CBC3-SHA was refused")
        else:
            obs.skipped.append("SWEET32: 3DES could not be tested locally")
        if any("RC4" in c.name for c in accepted):
            obs.vulnerabilities["RC4"] = VulnResult(vulnerable=True, detail="an RC4 suite is accepted")
        elif "RC4-SHA" in rejected:
            obs.vulnerabilities["RC4"] = VulnResult(vulnerable=False, detail="RC4-SHA was refused")
        else:
            obs.skipped.append("RC4: could not be tested locally")

    def _verify_chain(self, obs: TlsObservation, host: str, ip: str) -> None:
        cert = obs.certificate
        if cert is None:
            return
        try:
            ctx = self._context(None, "DEFAULT", verify=True)
            with self._connect(ctx, host, ip) as sock:
                cert.chain_trusted = True
                getter = getattr(sock, "get_verified_chain", None)
                if getter is None:
                    obs.skipped.append("chain details: needs Python 3.13 or testssl.sh")
                    return
                for der in getter()[1:-1]:
                    parsed = x509.load_der_x509_certificate(bytes(der))
                    digest = parsed.signature_hash_algorithm
                    text = digest.name.lower() if digest is not None else ""
                    if "md5" in text or "sha1" in text:
                        cert.chain_issues.append(f"an intermediate is signed with {text}")
        except ssl.SSLCertVerificationError as exc:
            cert.chain_trusted = False
            cert.chain_issues.append(exc.verify_message[:200])
        except (LocalRefusal, ssl.SSLError, OSError, TimeoutError, ValueError, TypeError):
            obs.skipped.append("chain trust: the verifying handshake did not complete")

    # ---------------------------------------------------------- certificate

    @staticmethod
    def _certificate(der: bytes) -> CertInfo | None:
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            return None
        info = CertInfo(not_before=cert.not_valid_before_utc, not_after=cert.not_valid_after_utc)
        cns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        info.subject_cn = str(cns[0].value) if cns else None
        info.issuer = cert.issuer.rfc4514_string()[:300]
        with contextlib.suppress(x509.ExtensionNotFound):
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            info.sans = [str(n) for n in ext.get_values_for_type(x509.DNSName)][:200]
            info.sans += [str(n) for n in ext.get_values_for_type(x509.IPAddress)][:50]
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            info.key_type, info.key_bits = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            info.key_type, info.key_bits = "EC", key.curve.key_size
        elif isinstance(key, dsa.DSAPublicKey):
            info.key_type, info.key_bits = "DSA", key.key_size
        elif isinstance(key, ed25519.Ed25519PublicKey):
            info.key_type, info.key_bits = "Ed25519", 256
        elif isinstance(key, ed448.Ed448PublicKey):
            info.key_type, info.key_bits = "Ed448", 456
        oid = cert.signature_algorithm_oid
        info.sig_alg = getattr(oid, "_name", oid.dotted_string)
        return info

    # ----------------------------------------------------------------- HSTS

    def _hsts(self, obs: TlsObservation, host: str, ip: str) -> None:
        """One HEAD request over a fresh handshake to the pinned address. HEAD is a safe method."""
        try:
            ctx = self._context(None, "DEFAULT:@SECLEVEL=0")
            with self._connect(ctx, host, ip) as sock:
                authority = f"[{host}]" if ":" in host else host
                request = f"HEAD / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: gva\r\nConnection: close\r\n\r\n"
                sock.sendall(request.encode("ascii", "ignore"))
                data = b""
                while b"\r\n\r\n" not in data and len(data) < self.HEADER_LIMIT:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        except (LocalRefusal, ssl.SSLError, OSError, TimeoutError):
            obs.skipped.append("HSTS: the HTTPS request did not complete")
            return
        values = [
            line.split(":", 1)[1].strip()
            for line in data.decode("latin-1").split("\r\n")[1:]
            if line.lower().startswith("strict-transport-security:")
        ]
        if not values:
            if data.startswith(b"HTTP/"):
                obs.hsts_max_age, obs.hsts_include_subdomains, obs.hsts_preload = 0, False, False
            else:
                obs.skipped.append("HSTS: the server did not answer HTTP")
            return
        obs.hsts_max_age, obs.hsts_include_subdomains, obs.hsts_preload = self.parse_hsts(values[0])
        if len(values) > 1:
            obs.skipped.append("HSTS: more than one header was sent; only the first was read")

    @staticmethod
    def parse_hsts(value: str) -> tuple[int | None, bool, bool]:
        """Return (max-age, includeSubDomains, preload). max-age is None when missing or not a number."""
        max_age: int | None = None
        include = preload = False
        for part in value[:1000].split(";"):
            directive = part.strip().lower()
            if directive.startswith("max-age="):
                digits = directive.split("=", 1)[1].strip().strip('"')
                if max_age is None and digits.isdigit() and len(digits) < 12:
                    max_age = int(digits)
            elif directive == "includesubdomains":
                include = True
            elif directive == "preload":
                preload = True
        return max_age, include, preload
