"""What GVA is allowed to touch: the scope file model and the guard that enforces it.

Every tool's ``collect`` and every workflow step goes through ``ScopeGuard`` before any
packet leaves the machine. A name that resolves to an address outside the scope is
refused after resolution, not only by its spelling.

Deny rules always beat allow rules, and anything not allowed is refused.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import unicodedata
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Literal
from urllib.parse import unquote, urlsplit

import idna
import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    IPvAnyNetwork,
    ValidationError,
    field_validator,
    model_validator,
)

from gva.errors import ConfigError, ScopeViolation

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class SafetyTier(StrEnum):
    """How much a tool touches its target.

    ``passive`` sends nothing to the target, ``safe_active`` makes benign contact
    (DNS, TCP connect, TLS handshake, HTTP GET), ``intrusive`` covers root scans,
    NSE vuln scripts and state-changing API tests.
    """

    PASSIVE = "passive"
    SAFE_ACTIVE = "safe_active"
    INTRUSIVE = "intrusive"

    @property
    def rank(self) -> int:
        """0 for passive, 1 for safe_active, 2 for intrusive, so tiers can be compared."""
        return {SafetyTier.PASSIVE: 0, SafetyTier.SAFE_ACTIVE: 1, SafetyTier.INTRUSIVE: 2}[self]


class PortRange(BaseModel):
    """An inclusive port range. Accepts ``443``, ``"443"`` or ``"1-1024"``.

    Ports must sit in 1-65535 and a range must not run backwards. ``Scope.from_file``
    turns the resulting validation error into ``ConfigError``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    start: int = Field(ge=1, le=65535)
    end: int = Field(ge=1, le=65535)

    @model_validator(mode="before")
    @classmethod
    def _parse_shorthand(cls, value: Any) -> Any:
        # The scope file writes ports as 443 or "1-1024"; turn both into start/end.
        if isinstance(value, bool):
            raise ValueError("a port must be a number or a range like 1-1024")
        if isinstance(value, int):
            return {"start": value, "end": value}
        if isinstance(value, str):
            text = value.strip()
            low, sep, high = (part.strip() for part in text.partition("-"))
            # Only ASCII digits: str.isdigit() also accepts other scripts' digits and superscripts.
            if not (low.isascii() and low.isdigit()) or (sep and not (high.isascii() and high.isdigit())):
                raise ValueError(f"not a port or port range: {value!r}")
            return {"start": int(low), "end": int(high) if sep else int(low)}
        return value

    @model_validator(mode="after")
    def _not_reversed(self) -> PortRange:
        if self.start > self.end:
            raise ValueError(f"port range {self.start}-{self.end} runs backwards")
        return self

    def __contains__(self, port: object) -> bool:
        return isinstance(port, int) and self.start <= port <= self.end


class ScopeRules(BaseModel):
    """One side of a scope file (``allow`` or ``deny``): networks, domains, URLs and ports.

    Domain rules: ``"example.com"`` matches only the apex, ``"*.example.com"`` matches
    subdomains but not the apex. URL rules match by scheme, host, port and path prefix.
    Domains are IDNA-normalised and lowercased at load. IPv4 prefixes shorter than /8 and
    IPv6 prefixes shorter than /32 are refused as "scope too broad".
    """

    model_config = ConfigDict(extra="forbid")

    MIN_PREFIX: ClassVar[dict[int, int]] = {4: 8, 6: 32}
    DEFAULT_PORTS: ClassVar[dict[str, int]] = {"http": 80, "https": 443}
    _LABEL: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

    cidrs: list[IPvAnyNetwork] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[HttpUrl] = Field(default_factory=list)
    ports: list[PortRange] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def _not_too_broad(cls, networks: list[IPNetwork]) -> list[IPNetwork]:
        for net in networks:
            if net.prefixlen < cls.MIN_PREFIX[net.version]:
                raise ConfigError(f"scope too broad: {net} is shorter than /{cls.MIN_PREFIX[net.version]}")
        return networks

    @field_validator("domains")
    @classmethod
    def _normalise_domains(cls, names: list[str]) -> list[str]:
        normalised = []
        for name in names:
            wildcard = name.strip().startswith("*.")
            host = cls.normalise_host(name.strip()[2:] if wildcard else name)
            if wildcard and "." not in host:
                raise ValueError(f"wildcard {name!r} covers a whole top-level domain")
            normalised.append(f"*.{host}" if wildcard else host)
        return normalised

    @classmethod
    def normalise_host(cls, raw: str) -> str:
        """Lowercase, IDNA-encode and drop the trailing dot.

        Raises ``ValueError`` for anything that is not a hostname.
        """
        text = raw.strip().removesuffix(".")
        if not text:
            raise ValueError("empty host name")
        # Invisible and bidi characters would otherwise be silently dropped by IDNA mapping.
        if any(unicodedata.category(ch)[0] in "CZ" for ch in text):
            raise ValueError(f"control or invisible character in host name {raw!r}")
        try:
            ascii_name = idna.encode(text, uts46=True).decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"not a valid host name: {raw!r}") from exc
        if len(ascii_name) > 253 or not all(cls._LABEL.match(label) for label in ascii_name.split(".")):
            raise ValueError(f"not a valid host name: {raw!r}")
        return ascii_name

    @staticmethod
    def unwrap_ipv6(ip: ipaddress.IPv6Address) -> IPAddress:
        """Return the IPv4 address hidden inside an IPv6 one, else the address itself.

        Mapped, NAT64, 6to4 and IPv4-compatible addresses all hide one.
        """
        bits = int(ip)
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if bits >> 32 == 0x0064FF9B << 64:
            return ipaddress.IPv4Address(bits & 0xFFFFFFFF)
        if bits >> 112 == 0x2002:
            return ipaddress.IPv4Address((bits >> 80) & 0xFFFFFFFF)
        if bits >> 32 == 0 and bits > 1:
            return ipaddress.IPv4Address(bits & 0xFFFFFFFF)
        return ip

    @staticmethod
    def parse_ip(text: str) -> IPAddress | None:
        """Parse an address, unwrapping IPv4-mapped IPv6 so ``::ffff:10.0.0.1`` is judged as 10.0.0.1."""
        try:
            ip = ipaddress.ip_address(text.strip().strip("[]"))
        except ValueError:
            return None
        if "%" in text:  # zone ids make an address spelling ambiguous
            return None
        if isinstance(ip, ipaddress.IPv6Address):
            return ScopeRules.unwrap_ipv6(ip)
        return ip

    @staticmethod
    def normalise_path(path: str) -> str:
        """Decode and collapse ``..`` so a path cannot climb out of an allowed prefix."""
        collapsed = posixpath.normpath(unquote(path) or "/")
        return "/" if collapsed.startswith("//") and collapsed.strip("/") == "" else "/" + collapsed.lstrip("/")

    @property
    def admits_targets(self) -> bool:
        """True when at least one network, domain or URL is listed."""
        return bool(self.cidrs or self.domains or self.urls)

    def host_rule(self, host: str) -> str | None:
        """The rule that covers this host or address, or None."""
        ip = self.parse_ip(host)
        if ip is not None:
            return next((str(n) for n in self.cidrs if n.version == ip.version and ip in n), None)
        for rule in self.domains:
            if host == rule or (rule.startswith("*.") and host.endswith(rule[1:])):
                return rule
        return None

    def network_rule(self, net: IPNetwork, *, overlap: bool) -> str | None:
        """The listed network that contains ``net`` (or, with ``overlap``, touches it)."""
        for rule in self.cidrs:
            if rule.version != net.version:
                continue
            if net.overlaps(rule) if overlap else net.subnet_of(rule):  # type: ignore[arg-type]
                return str(rule)
        return None

    def url_rule(self, scheme: str, host: str, port: int, path: str, *, strict: bool = True) -> str | None:
        """The URL rule that matches by scheme, host, port and path prefix, or None.

        With ``strict=False`` (used for deny rules) scheme and port are ignored and the
        path is compared case-insensitively, so a deny cannot be dodged by switching http/https.
        """
        wanted = self.normalise_path(path)
        wanted = wanted if strict else wanted.lower()
        for rule in self.urls:
            rule_path = self.normalise_path(rule.path or "/").rstrip("/")
            rule_path = rule_path if strict else rule_path.lower()
            rule_host = (rule.host or "").strip("[]").lower()
            same_place = (rule.scheme, rule_host, rule.port) == (scheme, host, port) if strict else rule_host == host
            if same_place and (wanted == rule_path or wanted.startswith(rule_path + "/") or not rule_path):
                return str(rule)
        return None

    def port_rule(self, port: int) -> str | None:
        """The listed port range that holds this port, or None."""
        return next((f"{r.start}-{r.end}" for r in self.ports if port in r), None)


class SafetyPolicy(BaseModel):
    """What the scope owner allows beyond safe, benign contact.

    Intrusive tools need ``allow_intrusive`` here *and* the ``--allow-intrusive`` flag.
    State-changing API tests need ``allow_state_changing_api`` *and* ``non_production``.
    """

    model_config = ConfigDict(extra="forbid")

    allow_intrusive: bool = False
    allow_state_changing_api: bool = False
    non_production: bool = False


class Limits(BaseModel):
    """Rate and size limits every tool and workflow respects."""

    model_config = ConfigDict(extra="forbid")

    requests_per_second: float = Field(default=5, gt=0)
    max_hosts: int = Field(default=256, ge=1)


class Target(BaseModel):
    """A target string after parsing: its kind, normalised value, host and explicit port."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    MAX_LENGTH: ClassVar[int] = 2048

    kind: Literal["ip", "cidr", "domain", "url"]
    value: str
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)

    @classmethod
    def parse(cls, raw: str) -> Target:
        """Turn a target string into a ``Target``. Raises ``ScopeViolation`` for anything unusable."""
        if not isinstance(raw, str):
            raise ScopeViolation(f"target must be text, got {type(raw).__name__}")
        text = raw.strip()
        if not text:
            raise ScopeViolation("target is empty")
        if len(text) > cls.MAX_LENGTH:
            raise ScopeViolation(f"target is longer than {cls.MAX_LENGTH} characters")
        if "\\" in text or any(unicodedata.category(ch)[0] in "CZ" for ch in text):
            raise ScopeViolation(f"target {text[:60]!r} has spaces, control, invisible or backslash characters")
        try:
            if "://" in text:
                return cls._parse_url(text)
            if "/" in text:
                net = ipaddress.ip_network(text, strict=True)
                return cls(kind="cidr", value=str(net))
            ip = ScopeRules.parse_ip(text)
            if ip is not None:
                return cls(kind="ip", value=str(ip), host=str(ip))
            host = ScopeRules.normalise_host(text)
            return cls(kind="domain", value=host, host=host)
        except ValueError as exc:
            raise ScopeViolation(f"target {text[:60]!r} is not a valid IP, CIDR, domain or URL: {exc}") from exc

    @classmethod
    def is_network_target(cls, raw: str) -> bool:
        """True when ``raw`` parses as an IP, CIDR, domain or URL and is not an existing file.

        A passive tool's primary input may be a file path or a token (a JWT); such a value
        contacts nothing, so callers do not check it against scope.
        """
        try:
            if Path(raw).exists():
                return False
        except (OSError, ValueError):
            pass
        try:
            cls.parse(raw)
        except ScopeViolation:
            return False
        return True

    @classmethod
    def _parse_url(cls, text: str) -> Target:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in ScopeRules.DEFAULT_PORTS:
            raise ValueError(f"scheme {scheme!r} is not http or https")
        if "@" in parts.netloc:
            raise ValueError("credentials in a URL are not accepted")
        if not parts.hostname:
            raise ValueError("URL has no host")
        port = parts.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError(f"port {port} is out of range")
        ip = ScopeRules.parse_ip(parts.hostname)
        host = str(ip) if ip is not None else ScopeRules.normalise_host(parts.hostname)
        netloc = f"[{host}]" if ip is not None and ip.version == 6 else host
        value = f"{scheme}://{netloc}{f':{port}' if port else ''}{parts.path}{f'?{parts.query}' if parts.query else ''}"
        return cls(kind="url", value=value, host=host, port=port)


class Scope(BaseModel):
    """A whole scope file. Deny rules always beat allow rules."""

    model_config = ConfigDict(extra="forbid")

    MAX_FILE_BYTES: ClassVar[int] = 1_048_576

    allow: ScopeRules = Field(default_factory=ScopeRules)
    deny: ScopeRules = Field(default_factory=ScopeRules)
    safety: SafetyPolicy = Field(default_factory=SafetyPolicy)
    limits: Limits = Field(default_factory=Limits)

    @classmethod
    def from_file(cls, path: Path) -> Scope:
        """Load a YAML scope file with ``yaml.safe_load``.

        A missing file, invalid YAML or unknown keys raise ``ConfigError``.
        """
        try:
            with path.open("rb") as handle:
                raw = handle.read(cls.MAX_FILE_BYTES + 1)
            if len(raw) > cls.MAX_FILE_BYTES:
                raise ConfigError(f"scope file {path} is too large (over {cls.MAX_FILE_BYTES} bytes)")
            data = yaml.safe_load(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ConfigError(f"scope file {path} must be a mapping of allow/deny/safety/limits")
            return cls.model_validate(data)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, RecursionError, MemoryError) as exc:
            raise ConfigError(f"cannot read scope file {path}: {exc}") from exc
        except ValidationError as exc:
            raise ConfigError(f"invalid scope file {path}: {exc}") from exc

    @classmethod
    def single_target(cls, target: str) -> Scope:
        """An implicit scope for one target given on the command line.

        It admits only that host (and its exact address when the target is an IP) and
        only the ``passive`` and ``safe_active`` tiers.
        """
        try:
            parsed = Target.parse(target)
        except ScopeViolation as exc:
            raise ConfigError(str(exc)) from exc
        if parsed.kind == "cidr":
            return cls(allow=ScopeRules(cidrs=[parsed.value]))
        if parsed.host is None:  # every non-network target has a host; this keeps that promise checked
            raise ConfigError(f"target {target!r} names no host")
        if ScopeRules.parse_ip(parsed.host) is not None:
            return cls(allow=ScopeRules(cidrs=[parsed.host]))
        return cls(allow=ScopeRules(domains=[parsed.host]))

    @classmethod
    def passive_only(cls) -> Scope:
        """A scope that admits no target at all, for passive tools run without a scope file."""
        return cls()


class ScopeGuard:
    """Checks targets, resolved addresses, ports and safety tiers against a scope.

    Every check raises ``ScopeViolation`` naming the rule that refused it.
    """

    def __init__(self, scope: Scope, allow_intrusive_flag: bool = False) -> None:
        """Keep the scope and whether ``--allow-intrusive`` was passed."""
        self._scope = scope
        self._allow_intrusive_flag = allow_intrusive_flag

    @property
    def scope(self) -> Scope:
        """The scope this guard enforces. Read it; never change it during a run."""
        return self._scope

    @property
    def limits(self) -> Limits:
        """The scope's rate and size limits (requests per second, maximum hosts per run)."""
        return self._scope.limits

    def check_target(self, target: str) -> Target:
        """Parse a target (IP, CIDR, domain or URL) and refuse it unless the scope allows it.

        Hostnames are IDNA-normalised, lowercased and have a trailing dot removed.
        Empty, whitespace-only, over-long or control-character targets are refused.
        """
        parsed = Target.parse(target)
        allow, deny = self._scope.allow, self._scope.deny
        if parsed.kind == "cidr":
            net = ipaddress.ip_network(parsed.value)
            if rule := deny.network_rule(net, overlap=True):
                raise ScopeViolation(f"{parsed.value} overlaps deny rule {rule}")
            if allow.network_rule(net, overlap=False) is None:
                raise ScopeViolation(f"{parsed.value} is not covered by any allow rule")
            return parsed
        if parsed.host is None:  # every non-network target has a host; this keeps that promise checked
            raise ScopeViolation(f"{parsed.value} names no host")
        url = urlsplit(parsed.value) if parsed.kind == "url" else None
        port = parsed.port or (ScopeRules.DEFAULT_PORTS[url.scheme] if url else None)
        denied = deny.host_rule(parsed.host)
        allowed = allow.host_rule(parsed.host)
        if url is not None and port is not None:
            denied = denied or deny.url_rule(url.scheme, parsed.host, port, url.path, strict=False)
            allowed = allowed or allow.url_rule(url.scheme, parsed.host, port, url.path)
        if denied:
            raise ScopeViolation(f"{parsed.value} is refused by deny rule {denied}")
        if not allowed:
            raise ScopeViolation(f"{parsed.value} is not covered by any allow rule")
        if url is not None and port is not None:
            self.check_port(port)
        return parsed

    def check_resolved(self, name: str, ips: Sequence[str]) -> None:
        """Refuse a name whose resolved addresses fall outside the scope (CNAME escape, DNS rebinding)."""
        allow, deny = self._scope.allow, self._scope.deny
        if not ips:
            raise ScopeViolation(f"{name} resolved to no addresses, so it cannot be checked against the scope")
        for raw in ips:
            ip = ScopeRules.parse_ip(raw) if isinstance(raw, str) else None
            if ip is None:
                raise ScopeViolation(f"{name} resolved to {raw!r}, which is not an IP address")
            if rule := deny.host_rule(str(ip)):
                raise ScopeViolation(f"{name} resolved to {ip}, refused by deny rule {rule}")
            if allow.host_rule(str(ip)) is not None:
                continue  # an allow network explicitly covers it
            if allow.cidrs:
                raise ScopeViolation(f"{name} resolved to {ip}, which is outside the allowed networks")
            # A name-only scope never vouches for private, loopback, link-local, reserved or
            # multicast space. Python counts most multicast ranges as global, so ask for it apart.
            if not ip.is_global or ip.is_multicast:
                raise ScopeViolation(f"{name} resolved to {ip}, a non-public address the scope does not list")

    def check_tier(self, tier: SafetyTier) -> None:
        """Refuse a tier the scope does not allow. Intrusive needs both the flag and the policy."""
        if tier is SafetyTier.PASSIVE:
            return
        if not self._scope.allow.admits_targets:
            raise ScopeViolation(f"{tier.value} tools need a scope that admits targets; this scope allows passive only")
        if tier is SafetyTier.INTRUSIVE:
            missing = [
                label
                for label, ok in (
                    ("the --allow-intrusive flag", self._allow_intrusive_flag),
                    ("safety.allow_intrusive in the scope file", self._scope.safety.allow_intrusive),
                )
                if not ok
            ]
            if missing:
                raise ScopeViolation(f"intrusive tools need {' and '.join(missing)}")

    def check_port(self, port: int) -> None:
        """Refuse a port outside the allowed port ranges (no port rules means all ports allowed)."""
        allow, deny = self._scope.allow, self._scope.deny
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ScopeViolation(f"port {port!r} is not a valid port")
        if rule := deny.port_rule(port):
            raise ScopeViolation(f"port {port} is refused by deny rule {rule}")
        if allow.ports and allow.port_rule(port) is None:
            raise ScopeViolation(f"port {port} is outside the allowed ports")

    def check_state_changing(self) -> None:
        """Refuse state-changing API calls unless the policy allows them on a non-production target."""
        policy = self._scope.safety
        if not (policy.allow_state_changing_api and policy.non_production):
            raise ScopeViolation(
                "state-changing API calls need safety.allow_state_changing_api and safety.non_production "
                "in the scope file"
            )
