"""Log triage: detection rules for network, web, DNS, sign-in and application logs.

The Sigma rules and stateful checks in ``gva.ingest.detectors`` read API activity (CloudTrail,
Azure, GCP audit). The rules here read everything else the store holds: flow and firewall
records (OCSF 4001), web and load balancer requests (4002), DNS queries (4003), sign-ins
(3002 and sshd, PAM or app log lines) and plain application logs (any record with a message,
including lines of an unknown format stored raw).

Every rule is deterministic, runs on the store's read-only connection and has typed options.
``[settings.triage]`` (or ``--disable-rule`` / ``--rule-option`` for one run) switches rules
off and changes their options; an unknown rule id or option is a ``ConfigError``. Each rule
reads at most ``max_rows`` records, newest-agnostic, in time order.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from datetime import datetime
from functools import lru_cache
from typing import Any, ClassVar
from urllib.parse import unquote_plus

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from gva.core.evidence import Severity
from gva.errors import ConfigError
from gva.ingest.detectors import MAX_RECORD_IDS, Detector, DetectorHit
from gva.ingest.store import EventStore

__all__ = ["FAMILIES", "RULES", "TriageDetector", "TriageRule", "build_rules", "describe_rules"]

FAMILIES: dict[str, str] = {
    "network": "network and flow rules",
    "web": "web request rules",
    "dns": "DNS rules",
    "auth": "sign-in rules",
    "app": "application log rules",
}

# -- shared helpers --------------------------------------------------------------------------

_DENIED = re.compile(r"(?i)\b(?:reject(?:ed)?|den(?:y|ied)|drop(?:ped)?|block(?:ed)?|d|rej|refused)\b")
_ACCEPTED = re.compile(r"(?i)\b(?:accept(?:ed)?|allow(?:ed)?|pass(?:ed)?|a|permit(?:ted)?)\b")


def denied(action: str | None, state: str | None = None) -> bool:
    """True when a flow record's action (or a Zeek connection state) says it was refused."""
    if action and _DENIED.search(action) and not _ACCEPTED.search(action):
        return True
    return (state or "").lower() in {"rej", "reji"}


def accepted(action: str | None) -> bool:
    return bool(action) and _ACCEPTED.search(action or "") is not None and not _DENIED.search(action or "")


@lru_cache(maxsize=65536)
def is_public(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


@lru_cache(maxsize=65536)
def is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_private and not address.is_loopback


def peak_count(rows: list[dict[str, Any]], window_s: int) -> tuple[int, int, int]:
    """Most rows inside any ``window_s`` window: (count, first index, last index). Rows are time-sorted."""
    best = (0, 0, -1)
    start = 0
    for end, row in enumerate(rows):
        while (row["time"] - rows[start]["time"]).total_seconds() > window_s:
            start += 1
        if end - start + 1 > best[0]:
            best = (end - start + 1, start, end)
    return best


def peak_distinct(rows: list[dict[str, Any]], key: str, window_s: int) -> tuple[int, int, int]:
    """Most distinct ``row[key]`` values inside any ``window_s`` window: (count, first, last)."""
    best = (0, 0, -1)
    seen: Counter[Any] = Counter()
    start = 0
    for end, row in enumerate(rows):
        seen[row[key]] += 1
        while (row["time"] - rows[start]["time"]).total_seconds() > window_s:
            old = rows[start][key]
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) > best[0]:
            best = (len(seen), start, end)
    return best


def spread(rows: list[dict[str, Any]], first: int, last: int) -> list[str]:
    """Up to ``MAX_RECORD_IDS`` record ids spread across rows[first:last+1]."""
    picked = rows[first : last + 1]
    if len(picked) <= MAX_RECORD_IDS:
        return [row["record_id"] for row in picked]
    step = len(picked) / MAX_RECORD_IDS
    return [picked[int(i * step)]["record_id"] for i in range(MAX_RECORD_IDS)]


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _compile_patterns(patterns: dict[str, str], where: str) -> dict[str, re.Pattern[str]]:
    compiled: dict[str, re.Pattern[str]] = {}
    for name, pattern in patterns.items():
        if len(pattern) > 1000:
            raise ConfigError(f"{where}: pattern {name!r} is longer than 1000 characters")
        try:
            compiled[name] = re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}: pattern {name!r} does not compile ({exc})") from None
    return compiled


# -- rule base -------------------------------------------------------------------------------


class RuleOptions(BaseModel):
    """Options every rule takes. Rules add their own; unknown keys are refused."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Replace the rule's own severity: info, low, medium, high or critical.
    severity: str | None = None

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str | None) -> str | None:
        if value is not None:
            Severity.parse(value)
        return value


class WindowOptions(RuleOptions):
    window_s: int = Field(300, ge=1, le=86_400 * 7)
    medium: int = Field(10, ge=1)
    high: int = Field(100, ge=1)


class TriageRule:
    """One rule: an id, a family, typed options and ``detect`` over rows of its family."""

    rule_id: ClassVar[str]
    family: ClassVar[str]
    title: ClassVar[str]
    summary: ClassVar[str]
    attack: ClassVar[list[str]] = []
    Options: ClassVar[type[RuleOptions]] = RuleOptions

    def __init__(self, options: RuleOptions) -> None:
        self.options = options

    def severity(self, default: Severity) -> Severity:
        return Severity.parse(self.options.severity) if self.options.severity else default

    def hit(
        self, subject: str, title: str, description: str, severity: Severity, ids: list[str], total: int
    ) -> DetectorHit:
        return DetectorHit(
            rule_id=self.rule_id,
            rule_source="gva",
            title=title[:200],
            description=description[:1000],
            severity=self.severity(severity),
            subject=subject[:512] or "(unknown)",
            record_ids=ids[:MAX_RECORD_IDS],
            total_records=total,
            attack=list(self.attack),
            exact=False,
        )

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        raise NotImplementedError

    @staticmethod
    def grouped(
        rows: Iterable[dict[str, Any]], key: Callable[[dict[str, Any]], Any]
    ) -> dict[Any, list[dict[str, Any]]]:
        groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            value = key(row)
            if value is not None:
                groups[value].append(row)
        return groups


def _band(count: int, options: WindowOptions) -> Severity | None:
    if count >= options.high:
        return Severity.HIGH
    if count >= options.medium:
        return Severity.MEDIUM
    return None


# -- network (OCSF 4001) ---------------------------------------------------------------------


class DeniedBurst(TriageRule):
    rule_id = "GVA-ING-020"
    family = "network"
    title = "Burst of refused connections from one source"
    summary = "Many rejected, denied or dropped flows from one source address inside the window."
    attack: ClassVar[list[str]] = ["T1046"]

    class Options(WindowOptions):
        medium: int = Field(50, ge=1)
        high: int = Field(500, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        refused = [row for row in rows if row["src"] and denied(row["action"], row["state"])]
        for src, group in sorted(self.grouped(refused, lambda r: r["src"]).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        src,
                        f"{count} refused connections from {src}",
                        f"{count} flows from {src} were rejected or dropped within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


class PortScan(TriageRule):
    rule_id = "GVA-ING-021"
    family = "network"
    title = "Port scan of one host"
    summary = "One source reached many different ports on one destination inside the window."
    attack: ClassVar[list[str]] = ["T1046"]

    class Options(WindowOptions):
        medium: int = Field(20, ge=2)
        high: int = Field(100, ge=2)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        usable = [row for row in rows if row["src"] and row["dst"] and row["dport"] is not None]
        for (src, dst), group in sorted(self.grouped(usable, lambda r: (r["src"], r["dst"])).items()):
            if len({row["dport"] for row in group}) < opts.medium:
                continue
            count, first, last = peak_distinct(group, "dport", opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        src,
                        f"{src} probed {count} ports on {dst}",
                        f"{count} different destination ports on {dst} within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


class HostSweep(TriageRule):
    rule_id = "GVA-ING-022"
    family = "network"
    title = "Host sweep on one port"
    summary = "One source reached many different hosts on the same port inside the window."
    attack: ClassVar[list[str]] = ["T1046", "T1018"]

    class Options(WindowOptions):
        medium: int = Field(20, ge=2)
        high: int = Field(100, ge=2)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        usable = [row for row in rows if row["src"] and row["dst"] and row["dport"] is not None]
        for (src, port), group in sorted(self.grouped(usable, lambda r: (r["src"], r["dport"])).items()):
            if len({row["dst"] for row in group}) < opts.medium:
                continue
            count, first, last = peak_distinct(group, "dst", opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        src,
                        f"{src} swept {count} hosts on port {port}",
                        f"{count} different hosts on port {port} within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


class ExposedAdminPort(TriageRule):
    rule_id = "GVA-ING-023"
    family = "network"
    title = "Admin or database port reachable from the internet"
    summary = "Accepted flows from public addresses to remote-admin, database or cache ports."
    attack: ClassVar[list[str]] = ["T1133", "T1190"]

    class Options(RuleOptions):
        ports: list[int] = Field(
            default_factory=lambda: [22, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]
        )
        # Formats that log only allowed traffic, so a record with no action counts as accepted.
        allowed_only_formats: list[str] = Field(default_factory=lambda: ["gcp_vpc_flow"])
        min_sources: int = Field(1, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        ports = set(opts.ports)
        hits = []
        exposed = [
            row
            for row in rows
            if row["dport"] in ports
            and is_public(row["src"])
            and (accepted(row["action"]) or (not row["action"] and row["format"] in opts.allowed_only_formats))
            and not denied(row["action"], row["state"])
        ]
        for (dst, port), group in sorted(self.grouped(exposed, lambda r: (r["dst"], r["dport"])).items()):
            sources = {row["src"] for row in group}
            if len(sources) < opts.min_sources:
                continue
            hits.append(
                self.hit(
                    f"{dst}:{port}",
                    f"Port {port} on {dst} accepted traffic from the internet",
                    f"{len(group)} accepted flows from {len(sources)} public addresses to port {port}.",
                    Severity.HIGH,
                    spread(group, 0, len(group) - 1),
                    len(group),
                )
            )
        return hits


class LargeOutbound(TriageRule):
    rule_id = "GVA-ING-024"
    family = "network"
    title = "Large transfer from an internal host to the internet"
    summary = "Bytes sent from one private address to one public address over the run, above a threshold."
    attack: ClassVar[list[str]] = ["T1048"]

    class Options(RuleOptions):
        medium_bytes: int = Field(1_000_000_000, ge=1)
        high_bytes: int = Field(10_000_000_000, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        out = [row for row in rows if row["bytes"] and is_private(row["src"]) and is_public(row["dst"])]
        for (src, dst), group in sorted(self.grouped(out, lambda r: (r["src"], r["dst"])).items()):
            total = sum(int(row["bytes"]) for row in group)
            if total < opts.medium_bytes:
                continue
            severity = Severity.HIGH if total >= opts.high_bytes else Severity.MEDIUM
            biggest = sorted(group, key=lambda r: -int(r["bytes"]))
            hits.append(
                self.hit(
                    src,
                    f"{src} sent {total / 1e9:.2f} GB to {dst}",
                    f"{total:,} bytes in {len(group)} flows from {src} to the public address {dst}.",
                    severity,
                    [row["record_id"] for row in biggest[:MAX_RECORD_IDS]],
                    len(group),
                )
            )
        return hits


# -- web (OCSF 4002 and web server error logs) -----------------------------------------------


class WebScan(TriageRule):
    rule_id = "GVA-ING-030"
    family = "web"
    title = "Web content scanning"
    summary = "Many 404 responses for one client inside the window: someone guessing paths."
    attack: ClassVar[list[str]] = ["T1595.003"]

    class Options(WindowOptions):
        medium: int = Field(50, ge=1)
        high: int = Field(500, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        missing = [row for row in rows if row["src"] and row["code"] == 404]
        for src, group in sorted(self.grouped(missing, lambda r: r["src"]).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                paths = len({row["path"] for row in group[first : last + 1]})
                hits.append(
                    self.hit(
                        src,
                        f"{src} requested {count} missing pages",
                        f"{count} 404 responses ({paths} different paths) within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


class WebAuthFailures(TriageRule):
    rule_id = "GVA-ING-031"
    family = "web"
    title = "Burst of 401/403 responses for one client"
    summary = "Many unauthorised or forbidden responses for one client inside the window."
    attack: ClassVar[list[str]] = ["T1110"]

    class Options(WindowOptions):
        medium: int = Field(20, ge=1)
        high: int = Field(200, ge=1)
        codes: list[int] = Field(default_factory=lambda: [401, 403])

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        codes = set(opts.codes)
        hits = []
        failed = [row for row in rows if row["src"] and row["code"] in codes]
        for src, group in sorted(self.grouped(failed, lambda r: r["src"]).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        src,
                        f"{count} refused web requests from {src}",
                        f"{count} responses with status {sorted(codes)} within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


ATTACK_PATTERNS: dict[str, str] = {
    "sql_injection": r"(?i)union(?:\s|/\*[^*]{0,40}\*/){1,5}(?:all\s{1,5})?select"
    r"|\bor\s{1,5}'?\d{1,6}'?\s{0,5}=\s{0,5}'?\d"
    r"|sleep\(\s{0,5}\d|benchmark\(|information_schema|xp_cmdshell|'\s{0,3}--",
    "path_traversal": r"(?:\.\./|\.\.\\){2,}|/etc/(?:passwd|shadow)|\bwin\.ini\b|boot\.ini",
    "xss": r"(?i)<script|javascript:|\bon(?:error|load|mouseover)\s{0,5}=|<svg[^>]{0,40}on\w{1,20}=",
    "log4shell": r"(?i)\$\{(?:jndi|\$\{[^}]{0,20}\}j)",
    "command_injection": r"(?:;|\|\|?|&&|`|\$\()\s{0,3}"
    r"(?:cat|id|whoami|uname|wget|curl|bash|sh|nc|ncat|python\d?|perl)\b",
    "sensitive_file": r"(?i)/(?:\.env\b|\.git/|\.aws/|\.ssh/|\.htpasswd|wp-config\.php|phpinfo\.php|server-status"
    r"|\.ds_store|id_rsa|config\.json\b|backup\.(?:zip|sql|tar))",
    "ssrf_metadata": r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200",
}


class WebAttackPattern(TriageRule):
    rule_id = "GVA-ING-032"
    family = "web"
    title = "Attack pattern in requested URL"
    summary = "Request paths or queries carrying SQL injection, traversal, XSS, Log4Shell, command injection, "
    "SSRF or sensitive-file probes. Higher when the server answered 2xx."
    attack: ClassVar[list[str]] = ["T1190"]

    class Options(RuleOptions):
        # Extra patterns (name to regex) and names of built-in patterns to turn off.
        extra_patterns: dict[str, str] = Field(default_factory=dict)
        disabled_patterns: list[str] = Field(default_factory=list)

    def __init__(self, options: RuleOptions) -> None:
        super().__init__(options)
        opts: Any = options
        chosen = {k: v for k, v in ATTACK_PATTERNS.items() if k not in set(opts.disabled_patterns)}
        self.patterns = _compile_patterns({**chosen, **opts.extra_patterns}, self.rule_id)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            target = row["target"]
            if not target:
                continue
            text = target[:4096]
            decoded = unquote_plus(unquote_plus(text))
            for name, pattern in self.patterns.items():
                if pattern.search(decoded) or pattern.search(text):
                    groups[(row["src"] or "(unknown)", name)].append(row)
        hits = []
        for (src, name), group in sorted(groups.items()):
            served = [row for row in group if row["code"] is not None and 200 <= row["code"] < 300]
            severity = Severity.HIGH if served else Severity.MEDIUM
            note = f"; {len(served)} answered with 2xx" if served else ""
            hits.append(
                self.hit(
                    src,
                    f"{name.replace('_', ' ')} attempts from {src}",
                    f"{len(group)} requests matched the {name} pattern{note}.",
                    severity,
                    [r["record_id"] for r in (served + group)[:MAX_RECORD_IDS]],
                    len(group),
                )
            )
        return hits


class ServerErrorSpike(TriageRule):
    rule_id = "GVA-ING-033"
    family = "web"
    title = "Spike of 5xx server errors"
    summary = "Many 5xx responses for one host inside the window."

    class Options(WindowOptions):
        medium: int = Field(50, ge=1)
        high: int = Field(500, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        errors = [row for row in rows if row["code"] is not None and 500 <= row["code"] < 600]
        for host, group in sorted(self.grouped(errors, lambda r: r["host"] or r["format"]).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        host,
                        f"{count} server errors on {host}",
                        f"{count} 5xx responses within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


SCANNER_AGENTS = [
    "sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb", "ffuf", "wfuzz",
    "wpscan", "acunetix", "nessus", "openvas", "burpcollaborator", "netsparker", "whatweb", "feroxbuster",
    "httpx", "commix", "joomscan", "hydra", "zmeu", "morfeus", "jaeles", "arachni",
]  # fmt: skip


class ScannerAgent(TriageRule):
    rule_id = "GVA-ING-034"
    family = "web"
    title = "Known scanner user agent"
    summary = "Requests whose user agent names a vulnerability scanner or brute-force tool."
    attack: ClassVar[list[str]] = ["T1595.002"]

    class Options(RuleOptions):
        agents: list[str] = Field(default_factory=lambda: list(SCANNER_AGENTS))

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        agents = [agent.lower() for agent in opts.agents if agent]
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            agent = (row["ua"] or "").lower()
            name = next((a for a in agents if a in agent), None)
            if name:
                groups[(row["src"] or "(unknown)", name)].append(row)
        return [
            self.hit(
                src,
                f"{name} requests from {src}",
                f"{len(group)} requests with a {name} user agent.",
                Severity.MEDIUM,
                spread(group, 0, len(group) - 1),
                len(group),
            )
            for (src, name), group in sorted(groups.items())
        ]


# -- DNS (OCSF 4003) -------------------------------------------------------------------------


def base_domain(name: str) -> str:
    labels = [label for label in name.rstrip(".").lower().split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)


class DnsTunnel(TriageRule):
    rule_id = "GVA-ING-040"
    family = "dns"
    title = "Possible DNS tunnelling or exfiltration"
    summary = "Many long or high-entropy subdomains of one domain queried by one client."
    attack: ClassVar[list[str]] = ["T1071.004", "T1048.003"]

    class Options(RuleOptions):
        min_label: int = Field(40, ge=8, le=63)
        min_entropy: float = Field(3.8, ge=0, le=8)
        entropy_label: int = Field(20, ge=4, le=63)
        min_names: int = Field(10, ge=1)
        allow_domains: list[str] = Field(default_factory=list)

    def suspicious(self, name: str) -> bool:
        opts: Any = self.options
        labels = name.rstrip(".").split(".")[:-2]
        for label in labels:
            if len(label) >= opts.min_label:
                return True
            if len(label) >= opts.entropy_label and entropy(label.lower()) >= opts.min_entropy:
                return True
        return False

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        allowed = {domain.lower().rstrip(".") for domain in opts.allow_domains}
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            name = row["query"] or ""
            if not name or not self.suspicious(name):
                continue
            domain = base_domain(name)
            if domain not in allowed:
                groups[(row["src"] or "(unknown)", domain)].append(row)
        hits = []
        for (src, domain), group in sorted(groups.items()):
            names = len({row["query"] for row in group})
            if names >= opts.min_names:
                hits.append(
                    self.hit(
                        src,
                        f"{src} queried {names} unusual subdomains of {domain}",
                        f"{names} long or random-looking names under {domain}; DNS can carry data out.",
                        Severity.HIGH if names >= opts.min_names * 10 else Severity.MEDIUM,
                        spread(group, 0, len(group) - 1),
                        len(group),
                    )
                )
        return hits


class NxdomainBurst(TriageRule):
    rule_id = "GVA-ING-041"
    family = "dns"
    title = "Burst of failed DNS lookups"
    summary = "Many NXDOMAIN answers for one client inside the window (malware domain generation, typos at scale)."
    attack: ClassVar[list[str]] = ["T1568.002"]

    class Options(WindowOptions):
        medium: int = Field(100, ge=1)
        high: int = Field(1000, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        failed = [row for row in rows if (row["rcode"] or "").upper() in {"NXDOMAIN", "3"}]
        for src, group in sorted(self.grouped(failed, lambda r: r["src"] or "(unknown)").items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        src,
                        f"{count} failed lookups from {src}",
                        f"{count} NXDOMAIN answers within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


# -- sign-ins (OCSF 3002 and auth lines in syslog or app logs) --------------------------------

_IP = r"(?P<ip>[0-9A-Fa-f][0-9A-Fa-f.:]{1,44})"
_AUTH_LINES: list[tuple[str, re.Pattern[str]]] = [
    ("fail", re.compile(r"Failed (?:password|publickey|none|keyboard-interactive/pam) for (?:invalid user )?"
                        r"(?P<user>\S{1,128}) from " + _IP)),
    ("fail", re.compile(r"Invalid user (?P<user>\S{0,128}) from " + _IP)),
    ("fail", re.compile(r"authentication failure;[^\n]{0,300}?rhost=(?P<ip>\S{0,64})(?:\s+user=(?P<user>\S{1,128}))?")),
    ("success", re.compile(r"Accepted \S{1,40} for (?P<user>\S{1,128}) from " + _IP)),
    ("fail", re.compile(r"(?i)\b(?:log[- ]?in|log[- ]?on|sign[- ]?in|authentication|auth)\b[^\n]{0,40}?"
                        r"\b(?:fail(?:ed|ure|s)?|denied|invalid|rejected|unsuccessful)\b")),
    ("fail", re.compile(r"(?i)\b(?:failed|invalid|unsuccessful|wrong|bad)\b[^\n]{0,20}?"
                        r"\b(?:log[- ]?in|log[- ]?on|sign[- ]?in|password|credentials|authentication)\b")),
    ("success", re.compile(r"(?i)\b(?:log[- ]?in|log[- ]?on|sign[- ]?in|authentication)\b[^\n]{0,20}?"
                           r"\b(?:succe(?:ss|eded|ssful)|ok)\b")),
]  # fmt: skip
_USER = re.compile(r"(?i)\b(?:user(?:name)?|account|login)\s?[=:]\s?[\"']?(?P<user>[\w.@\\-]{1,128})")
_FROM = re.compile(r"(?i)\b(?:from|ip|addr|client|rhost|remote)(?:\s?[=:]\s?|\s)[\"']?" + _IP)


def auth_outcome(row: dict[str, Any]) -> tuple[str, str | None, str | None] | None:
    """(``fail`` or ``success``, user, source IP) for one record, or None when it is no sign-in."""
    user, ip = row.get("principal"), row.get("src_ip")
    op = (row.get("operation") or "").strip()
    status = (row.get("status") or "").lower()
    if row.get("class_uid") == 3002:
        if op == "4625" or status in {"failure", "failed", "fail"} or row.get("status_id") == 2:
            return "fail", user, ip
        if row.get("format") == "entra_signin":
            return ("fail" if row.get("error_code") else "success"), user, ip
        if op == "4624" or status in {"success", "succeeded"} or row.get("status_id") == 1:
            return "success", user, ip
    text = row.get("message") or ""
    if not text:
        return None
    for outcome, pattern in _AUTH_LINES:
        match = pattern.search(text[:4096])
        if match is None:
            continue
        found = match.groupdict()
        user = found.get("user") or user or ((m := _USER.search(text)) and m["user"]) or None
        ip = found.get("ip") or ip or ((m := _FROM.search(text)) and m["ip"]) or None
        return outcome, user, ip
    return None


class BruteForce(TriageRule):
    rule_id = "GVA-ING-050"
    family = "auth"
    title = "Brute-force sign-in attempts"
    summary = "Many failed sign-ins from one source inside the window (sshd, PAM, Windows 4625, Entra, app logs)."
    attack: ClassVar[list[str]] = ["T1110.001"]

    class Options(WindowOptions):
        medium: int = Field(10, ge=1)
        high: int = Field(100, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        fails = [row for row in rows if row["outcome"] == "fail"]
        for key, group in sorted(self.grouped(fails, lambda r: r["ip"] or (r["user"] and f"user {r['user']}")).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                users = len({row["user"] for row in group[first : last + 1] if row["user"]})
                hits.append(
                    self.hit(
                        key,
                        f"{count} failed sign-ins from {key}",
                        f"{count} failed sign-ins for {users} accounts within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


class PasswordSpray(TriageRule):
    rule_id = "GVA-ING-051"
    family = "auth"
    title = "Password spraying"
    summary = "One source failed to sign in to many different accounts inside the window."
    attack: ClassVar[list[str]] = ["T1110.003"]

    class Options(RuleOptions):
        window_s: int = Field(3600, ge=1, le=86_400 * 7)
        min_users: int = Field(10, ge=2)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        fails = [row for row in rows if row["outcome"] == "fail" and row["ip"] and row["user"]]
        for ip, group in sorted(self.grouped(fails, lambda r: r["ip"]).items()):
            count, first, last = peak_distinct(group, "user", opts.window_s)
            if count >= opts.min_users:
                hits.append(
                    self.hit(
                        ip,
                        f"{ip} tried {count} different accounts",
                        f"Failed sign-ins for {count} accounts within {opts.window_s} seconds.",
                        Severity.HIGH,
                        spread(group, first, last),
                        last - first + 1,
                    )
                )
        return hits


class SuccessAfterFailures(TriageRule):
    rule_id = "GVA-ING-052"
    family = "auth"
    title = "Successful sign-in after repeated failures"
    summary = "A source that failed several times inside the window then signed in: a guessed password?"
    attack: ClassVar[list[str]] = ["T1110", "T1078"]

    class Options(RuleOptions):
        window_s: int = Field(3600, ge=1, le=86_400 * 7)
        min_failures: int = Field(5, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        for ip, group in sorted(self.grouped(rows, lambda r: r["ip"]).items()):
            recent: deque[dict[str, Any]] = deque()
            for row in group:
                while recent and (row["time"] - recent[0]["time"]).total_seconds() > opts.window_s:
                    recent.popleft()
                if row["outcome"] == "fail":
                    recent.append(row)
                elif len(recent) >= opts.min_failures:
                    ids = [r["record_id"] for r in list(recent)[-(MAX_RECORD_IDS - 1) :]] + [row["record_id"]]
                    who = row["user"] or "an account"
                    hits.append(
                        self.hit(
                            ip,
                            f"{who} signed in from {ip} after {len(recent)} failures",
                            f"{len(recent)} failed sign-ins from {ip} within {opts.window_s} seconds, "
                            f"then a success for {who}.",
                            Severity.HIGH,
                            ids,
                            len(recent) + 1,
                        )
                    )
                    recent.clear()
        return hits


# -- application logs (any record with a message) --------------------------------------------

_ERROR_TEXT = re.compile(r"\b(?:ERROR|FATAL|CRITICAL|CRIT|PANIC|SEVERE|EMERG)\b|Traceback \(most recent call last\)"
                         r"|\bpanic: |Exception(?:: | in thread)|\[(?:error|crit|alert|emerg)\]")  # fmt: skip


class ErrorSpike(TriageRule):
    rule_id = "GVA-ING-060"
    family = "app"
    title = "Spike of application errors"
    summary = "Many error-level lines in one log inside the window."

    class Options(WindowOptions):
        medium: int = Field(50, ge=1)
        high: int = Field(500, ge=1)

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        opts: Any = self.options
        hits = []
        errors = [row for row in rows if row["time"] is not None and row["is_error"]]
        for source, group in sorted(self.grouped(errors, lambda r: r["source"]).items()):
            count, first, last = peak_count(group, opts.window_s)
            severity = _band(count, opts)
            if severity is not None:
                hits.append(
                    self.hit(
                        source,
                        f"{count} errors in {source}",
                        f"{count} error-level lines within {opts.window_s} seconds.",
                        severity,
                        spread(group, first, last),
                        count,
                    )
                )
        return hits


SECURITY_MESSAGES: dict[str, tuple[str, str]] = {
    "sql_error": (
        r"You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|syntax error at or near|"
        r"unterminated quoted string|SQLITE_ERROR",
        "medium",
    ),
    "invalid_token": (
        r"(?i)\binvalid (?:jwt|token|signature|csrf)|jwt (?:expired|malformed)|signature verification "
        r"failed|csrf token (?:mismatch|missing)",
        "low",
    ),
    "deserialization": (
        r"(?i)deserializ\w{0,10} (?:error|failed|exception)|InvalidClassException|"
        r"ObjectInputStream|pickle\.loads|unserialize\(\)",
        "medium",
    ),
    "privilege": (
        r"(?i)\bsudo\b[^\n]{0,80}\b(?:incorrect password|NOT in sudoers|authentication failure)|"
        r"\bsu: (?:FAILED|pam_authenticate)",
        "high",
    ),
    "account_change": (
        r"(?i)\b(?:useradd|adduser|usermod|groupadd)\b[^\n]{0,80}\b(?:new user|add|changed)|"
        r"new user: name=",
        "medium",
    ),
    "crash": (r"(?i)\bsegfault at\b|Out of memory: Killed process|OOMKilled|core dumped", "low"),
    "web_attack": (r"(?i)ModSecurity: Access denied|naxsi|\bWAF\b[^\n]{0,40}\bblock", "medium"),
    "log_cleared": (
        r"(?i)audit log was cleared|event log (?:was )?cleared|journal(?:ctl)? --vacuum|"
        r"\bEventID[\"': ]{1,4}(?:1102|104)\b",
        "high",
    ),
}


class SecurityMessage(TriageRule):
    rule_id = "GVA-ING-061"
    family = "app"
    title = "Security-relevant log message"
    summary = "Lines that point at an attack or a weakness: SQL errors, bad tokens, deserialisation, sudo/su "
    "failures, new accounts, crashes, WAF blocks, cleared logs."
    attack: ClassVar[list[str]] = []

    class Options(RuleOptions):
        # Extra patterns as name -> regex (severity medium), and built-in names to switch off.
        extra_patterns: dict[str, str] = Field(default_factory=dict)
        disabled_patterns: list[str] = Field(default_factory=list)

    def __init__(self, options: RuleOptions) -> None:
        super().__init__(options)
        opts: Any = options
        chosen = {k: v for k, v in SECURITY_MESSAGES.items() if k not in set(opts.disabled_patterns)}
        compiled = _compile_patterns({k: v[0] for k, v in chosen.items()} | opts.extra_patterns, self.rule_id)
        self.patterns = {
            name: (pattern, Severity.parse(chosen[name][1]) if name in chosen else Severity.MEDIUM)
            for name, pattern in compiled.items()
        }

    def detect(self, rows: list[dict[str, Any]]) -> list[DetectorHit]:
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            text = (row["message"] or "")[:4096]
            for name, (pattern, _) in self.patterns.items():
                if text and pattern.search(text):
                    groups[(row["source"], name)].append(row)
        return [
            self.hit(
                source,
                f"{name.replace('_', ' ')} messages in {source}",
                f"{len(group)} lines matched the {name} pattern.",
                self.patterns[name][1],
                spread(group, 0, len(group) - 1),
                len(group),
            )
            for (source, name), group in sorted(groups.items())
        ]


RULES: tuple[type[TriageRule], ...] = (
    DeniedBurst, PortScan, HostSweep, ExposedAdminPort, LargeOutbound,
    WebScan, WebAuthFailures, WebAttackPattern, ServerErrorSpike, ScannerAgent,
    DnsTunnel, NxdomainBurst,
    BruteForce, PasswordSpray, SuccessAfterFailures,
    ErrorSpike, SecurityMessage,
)  # fmt: skip

# Rules that live in ``gva.ingest.detectors`` but take their options from the same settings.
CORE_RULES: dict[str, tuple[str, dict[str, Any]]] = {
    "GVA-ING-001": ("Burst of access-denied API errors", {"window_s": 300, "medium": 10, "high": 50}),
    "GVA-ING-002": ("Audit logging turned off", {"restart_window_s": 3600}),
    "GVA-ING-003": ("First activity from a principal (with 004 and 005: first seen)", {}),
    "sigma": ("Bundled and user Sigma rules", {}),
}


# -- building and running -------------------------------------------------------------------


def _parse_value(text: str) -> Any:
    import json

    try:
        return json.loads(text)
    except ValueError:
        return text


def parse_rule_option(text: str) -> tuple[str, str, Any]:
    """``GVA-ING-021.medium=30`` becomes (rule, option, value); values are JSON when they parse."""
    target, sep, value = text.partition("=")
    rule, dot, option = target.strip().rpartition(".")
    if not sep or not dot or not rule or not option:
        raise ConfigError(f"rule option {text[:80]!r} is not RULE.option=value")
    return rule, option, _parse_value(value.strip())


def known_rule_ids() -> set[str]:
    return {rule.rule_id for rule in RULES} | set(CORE_RULES) | {"GVA-ING-004", "GVA-ING-005"}


def check_settings(disabled: Iterable[str], overrides: dict[str, dict[str, Any]]) -> None:
    known = known_rule_ids()
    unknown = sorted((set(disabled) | set(overrides)) - known)
    if unknown:
        raise ConfigError(f"unknown triage rule {', '.join(unknown)}; see gva ingest --list-rules")


def build_rules(disabled: Iterable[str] = (), overrides: dict[str, dict[str, Any]] | None = None) -> list[TriageRule]:
    """The enabled triage rules, each with its options checked."""
    overrides = overrides or {}
    off = set(disabled)
    check_settings(off, overrides)
    built: list[TriageRule] = []
    for rule in RULES:
        try:
            options = rule.Options.model_validate(overrides.get(rule.rule_id, {}))
        except ValidationError as exc:
            problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors(include_input=False))
            raise ConfigError(f"options for {rule.rule_id}: {problems}") from None
        if rule.rule_id not in off and options.enabled:
            built.append(rule(options))
    return built


def core_options(rule_id: str, overrides: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Options for a rule in ``gva.ingest.detectors``, with ``enabled`` taken out."""
    defaults = CORE_RULES.get(rule_id, ("", {}))[1]
    given = dict(overrides.get(rule_id, {}))
    given.pop("enabled", None)
    unknown = set(given) - set(defaults)
    if unknown:
        raise ConfigError(f"options for {rule_id}: unknown {', '.join(sorted(unknown))}; known: {', '.join(defaults)}")
    return {**defaults, **given}


def core_enabled(rule_id: str, disabled: Iterable[str], overrides: dict[str, dict[str, Any]]) -> bool:
    return rule_id not in set(disabled) and overrides.get(rule_id, {}).get("enabled", True) is not False


def describe_rules() -> list[dict[str, Any]]:
    """Every rule with its family, title and default options, for ``--list-rules`` and the docs."""
    items = [
        {"rule_id": rule_id, "family": "api", "title": title, "options": options}
        for rule_id, (title, options) in CORE_RULES.items()
    ]
    for rule in RULES:
        defaults = rule.Options().model_dump()
        items.append({"rule_id": rule.rule_id, "family": rule.family, "title": rule.title,
                      "summary": rule.summary, "options": defaults})  # fmt: skip
    return items


_NETWORK_SQL = """
SELECT record_id, time, format,
       json_extract_string(ocsf, '$.src_endpoint.ip') AS src,
       json_extract_string(ocsf, '$.dst_endpoint.ip') AS dst,
       TRY_CAST(json_extract_string(ocsf, '$.dst_endpoint.port') AS INTEGER) AS dport,
       json_extract_string(ocsf, '$.action') AS action,
       json_extract_string(raw, '$.conn_state') AS state,
       TRY_CAST(json_extract_string(ocsf, '$.traffic.bytes') AS BIGINT) AS bytes
FROM events WHERE class_uid = 4001 AND time IS NOT NULL ORDER BY time, record_id LIMIT ?
"""

_WEB_SQL = """
SELECT record_id, time, format,
       coalesce(src_ip, json_extract_string(ocsf, '$.src_endpoint.ip')) AS src,
       TRY_CAST(json_extract_string(ocsf, '$.http_response.code') AS INTEGER) AS code,
       json_extract_string(ocsf, '$.http_request.url.path') AS path,
       concat_ws('?', coalesce(json_extract_string(ocsf, '$.http_request.url.url_string'),
                               json_extract_string(ocsf, '$.http_request.url.path')),
                 json_extract_string(ocsf, '$.http_request.url.query_string')) AS target,
       json_extract_string(ocsf, '$.http_request.user_agent') AS ua,
       coalesce(json_extract_string(ocsf, '$.dst_endpoint.hostname'),
                json_extract_string(ocsf, '$.http_request.url.hostname')) AS host
FROM events WHERE class_uid = 4002 AND time IS NOT NULL
UNION ALL
SELECT record_id, time, format, src_ip AS src, NULL AS code, NULL AS path,
       json_extract_string(raw, '$.request') AS target, NULL AS ua, NULL AS host
FROM events WHERE format = 'web_error' AND time IS NOT NULL
ORDER BY time, record_id LIMIT ?
"""

_DNS_SQL = """
SELECT record_id, time, format,
       coalesce(src_ip, json_extract_string(ocsf, '$.src_endpoint.ip')) AS src,
       json_extract_string(ocsf, '$.query.hostname') AS query,
       json_extract_string(ocsf, '$.rcode') AS rcode
FROM events WHERE class_uid = 4003 AND time IS NOT NULL ORDER BY time, record_id LIMIT ?
"""

_AUTH_SQL = """
SELECT record_id, time, format, class_uid, principal, src_ip, operation, error_code,
       json_extract_string(ocsf, '$.status') AS status,
       TRY_CAST(json_extract_string(ocsf, '$.status_id') AS INTEGER) AS status_id,
       coalesce(json_extract_string(ocsf, '$.message'), line) AS message
FROM events
WHERE time IS NOT NULL AND (class_uid = 3002 OR (
      (class_uid IS NULL OR class_uid = 0)
      AND regexp_matches(line, '(?i)fail|invalid user|accepted|authenticat|log ?[io]n|sign ?in|denied|password')))
ORDER BY time, record_id LIMIT ?
"""

_APP_SQL = """
SELECT record_id, time, format, object_uri,
       TRY_CAST(json_extract_string(ocsf, '$.severity_id') AS INTEGER) AS severity_id,
       coalesce(json_extract_string(ocsf, '$.message'), line) AS message,
       json_extract_string(ocsf, '$.metadata.log_name') AS log_name
FROM events WHERE class_uid IS NULL OR class_uid IN (0, 1007, 3001)
ORDER BY time NULLS LAST, record_id LIMIT ?
"""


class TriageDetector(Detector):
    """Runs the enabled triage rules over the read-only store, one family query at a time."""

    name = "triage"

    def __init__(self, rules: list[TriageRule], max_rows: int = 2_000_000) -> None:
        super().__init__()
        self.rules = rules
        self.max_rows = max(1, int(max_rows))
        # Per family: (records read, rules run, hits).
        self.stats: dict[str, tuple[int, int, int]] = {}

    def families(self) -> list[str]:
        return [family for family in FAMILIES if any(rule.family == family for rule in self.rules)]

    def run(self, store: EventStore) -> list[DetectorHit]:
        hits: list[DetectorHit] = []
        for family in self.families():
            hits.extend(self.run_family(store, family))
        return hits

    def run_family(self, store: EventStore, family: str) -> list[DetectorHit]:
        rules = [rule for rule in self.rules if rule.family == family]
        if not rules:
            return []
        rows = self.rows(store, family)
        if len(rows) >= self.max_rows:
            self.warnings.append(f"{FAMILIES[family]} read only the first {self.max_rows:,} records")
        found: list[DetectorHit] = []
        for rule in rules:
            try:
                found.extend(rule.detect(rows) if rows else [])
            except (ValueError, TypeError, KeyError) as exc:  # one broken rule never costs the others
                self.warnings.append(f"{rule.rule_id} failed: {type(exc).__name__}: {str(exc)[:160]}")
        self.stats[family] = (len(rows), len(rules), len(found))
        return found

    def rows(self, store: EventStore, family: str) -> list[dict[str, Any]]:
        limit = [self.max_rows]
        if family == "network":
            return store.query(_NETWORK_SQL, limit)
        if family == "web":
            return store.query(_WEB_SQL, limit)
        if family == "dns":
            return store.query(_DNS_SQL, limit)
        if family == "auth":
            rows = []
            for row in store.query(_AUTH_SQL, limit):
                outcome = auth_outcome(row)
                if outcome is not None:
                    rows.append({**row, "outcome": outcome[0], "user": outcome[1], "ip": outcome[2]})
            return rows
        rows = []
        for row in store.query(_APP_SQL, limit):
            message = row["message"] or ""
            severity = row["severity_id"] or 0
            rows.append(
                {
                    **row,
                    "source": row["log_name"] or _short(row["object_uri"]),
                    "is_error": severity >= 4 or bool(_ERROR_TEXT.search(message[:2048])),
                }
            )
        return rows


def _short(uri: str | None) -> str:
    text = uri or "(unknown)"
    return text.rsplit("/", 1)[-1][:200] or text[:200]


def window_label(moment: datetime | None) -> str:
    return moment.isoformat() if moment else "-"
