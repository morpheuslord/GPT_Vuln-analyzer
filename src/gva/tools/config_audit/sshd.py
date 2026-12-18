"""sshd_config parsing and CIS-aligned hardening checks.

The checks follow the topics in the CIS benchmarks for OpenSSH servers (root login, empty
passwords, forwarding, algorithm strength, session limits, logging, banner). Section numbers
differ between benchmark editions, so findings name the topic and never invent a number.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import ClassVar

from pydantic import BaseModel

from gva.core.evidence import Severity
from gva.tools.config_audit.parsers import ConfigParser

KEYWORD_LINE = re.compile(r"^(\S+?)(?:\s*=\s*|\s+)(.*)$")
WEAK_CIPHERS = ("cbc", "arcfour", "3des", "blowfish", "cast128", "rc4")
WEAK_MACS = ("md5", "sha1", "umac-64", "-96")
WEAK_KEX = ("sha1", "group1", "group-exchange-sha1")
LIST_KEYWORDS = {"ciphers": WEAK_CIPHERS, "macs": WEAK_MACS, "kexalgorithms": WEAK_KEX}
MAX_VALUE = 1024  # longer than any real directive value; keeps hostile lines from bloating the report


@dataclass(frozen=True)
class SshdDirective:
    keyword: str
    value: str
    line_no: int


@dataclass
class SshdMatch:
    criteria: str
    line_no: int
    directives: list[SshdDirective] = field(default_factory=list)


@dataclass
class SshdConfig:
    """Global directives (first value wins, as in sshd), Match blocks and what was not followed."""

    globals: list[SshdDirective] = field(default_factory=list)
    matches: list[SshdMatch] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def first(self, keyword: str) -> SshdDirective | None:
        return next((d for d in self.globals if d.keyword == keyword), None)


class SshdParser(ConfigParser):
    """Reads an sshd_config file. Keywords are case-insensitive; ``Include`` is recorded, not followed."""

    def parse(self, text: str) -> SshdConfig:
        cfg = SshdConfig()
        current: SshdMatch | None = None
        for line_no, raw in enumerate(text.replace("\x00", "").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            found = KEYWORD_LINE.match(line)
            if not found:
                cfg.warnings.append(f"line {line_no}: no value for {line[:40]!r}")
                continue
            keyword, value = found.group(1).lower()[:64], found.group(2).strip().strip('"')[:MAX_VALUE]
            if keyword == "match":
                current = SshdMatch(value[:200], line_no)
                cfg.matches.append(current)
            elif keyword == "include":
                cfg.skipped.append(f"line {line_no}: Include {value[:80]} was not followed")
            else:
                (current.directives if current else cfg.globals).append(SshdDirective(keyword, value, line_no))
        return cfg


class SshdIssue(BaseModel):
    check_id: str
    title: str
    directive: str
    observed: str
    expected: str
    severity: Severity
    defaulted: bool = False
    source_lines: list[int] = []


@dataclass(frozen=True)
class SshdCheck:
    """One hardening rule: what the directive should be and how bad it is when it is not."""

    check_id: str
    keyword: str
    title: str
    expected: str
    default: str | None
    good: Callable[[str], bool]
    severity: Severity
    severity_by_value: dict[str, Severity] = field(default_factory=dict)


def _seconds(value: str) -> int:
    """Parse an sshd time value such as ``120``, ``2m`` or ``1h30m``."""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    total = 0
    parts = re.findall(r"(\d+)([smhdw]?)", value.lower())
    if not parts or "".join(n + u for n, u in parts) != value.lower().strip():
        raise ValueError(value)
    for number, unit in parts:
        total += int(number) * units.get(unit or "s", 1)
    return total


def _at_most(limit: int) -> Callable[[str], bool]:
    def check(value: str) -> bool:
        try:
            return 0 <= int(value) <= limit
        except ValueError:
            return False

    return check


def _equals(*accepted: str) -> Callable[[str], bool]:
    return lambda value: value.lower() in accepted


def _grace(value: str) -> bool:
    try:
        return 1 <= _seconds(value) <= 60
    except ValueError:
        return False


def _positive(value: str) -> bool:
    try:
        return int(value) > 0
    except ValueError:
        return False


class SshdAuditor:
    """Runs every ``SshdCheck`` against a parsed config and flags Match blocks that undo them."""

    CHECKS: tuple[SshdCheck, ...] = (
        SshdCheck(
            "GVA-SSH-001",
            "permitrootlogin",
            "Root login over SSH is allowed",
            "no",
            "prohibit-password",
            _equals("no"),
            Severity.LOW,
            {"yes": Severity.HIGH},
        ),
        SshdCheck(
            "GVA-SSH-002",
            "passwordauthentication",
            "Password authentication is enabled",
            "no",
            "yes",
            _equals("no"),
            Severity.MEDIUM,
        ),
        SshdCheck(
            "GVA-SSH-003",
            "permitemptypasswords",
            "Empty passwords are accepted",
            "no",
            "no",
            _equals("no"),
            Severity.CRITICAL,
        ),
        SshdCheck(
            "GVA-SSH-004",
            "hostbasedauthentication",
            "Host-based authentication is enabled",
            "no",
            "no",
            _equals("no"),
            Severity.HIGH,
        ),
        SshdCheck(
            "GVA-SSH-005", "ignorerhosts", "rhosts files are honoured", "yes", "yes", _equals("yes"), Severity.MEDIUM
        ),
        SshdCheck(
            "GVA-SSH-006",
            "maxauthtries",
            "Too many authentication attempts per connection",
            "4 or fewer",
            "6",
            _at_most(4),
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-007",
            "logingracetime",
            "Login grace time is too long",
            "1 to 60 seconds",
            "120",
            _grace,
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-008",
            "maxsessions",
            "Too many sessions per connection",
            "10 or fewer",
            "10",
            _at_most(10),
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-009",
            "clientaliveinterval",
            "Idle sessions are never probed",
            "greater than 0",
            "0",
            _positive,
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-010",
            "clientalivecountmax",
            "Too many missed keep-alives are tolerated",
            "3 or fewer",
            "3",
            _at_most(3),
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-011", "x11forwarding", "X11 forwarding is enabled", "no", "no", _equals("no"), Severity.MEDIUM
        ),
        SshdCheck(
            "GVA-SSH-012", "allowtcpforwarding", "TCP forwarding is allowed", "no", "yes", _equals("no"), Severity.LOW
        ),
        SshdCheck(
            "GVA-SSH-013",
            "permituserenvironment",
            "Users may set environment variables",
            "no",
            "no",
            _equals("no"),
            Severity.MEDIUM,
        ),
        SshdCheck(
            "GVA-SSH-014",
            "loglevel",
            "Log level hides authentication detail",
            "INFO or VERBOSE",
            "info",
            _equals("info", "verbose"),
            Severity.LOW,
        ),
        SshdCheck(
            "GVA-SSH-015",
            "banner",
            "No login banner is configured",
            "a banner file",
            "none",
            lambda v: v.lower() != "none",
            Severity.INFO,
        ),
        SshdCheck(
            "GVA-SSH-016",
            "strictmodes",
            "Strict file mode checking is off",
            "yes",
            "yes",
            _equals("yes"),
            Severity.MEDIUM,
        ),
        SshdCheck(
            "GVA-SSH-017",
            "protocol",
            "SSH protocol 1 is enabled",
            "2",
            None,
            lambda v: v.strip() == "2",
            Severity.CRITICAL,
        ),
        SshdCheck(
            "GVA-SSH-022",
            "usepam",
            "PAM is not used for authentication and session setup",
            "yes",
            "no",
            _equals("yes"),
            Severity.LOW,
        ),
    )
    ALGORITHM_IDS: ClassVar[dict[str, str]] = {
        "ciphers": "GVA-SSH-018",
        "macs": "GVA-SSH-019",
        "kexalgorithms": "GVA-SSH-020",
    }
    ACCESS_LISTS = ("allowusers", "allowgroups", "denyusers", "denygroups")

    def audit(self, cfg: SshdConfig) -> list[SshdIssue]:
        issues: list[SshdIssue] = []
        for check in self.CHECKS:
            issue = self._check_global(cfg, check)
            if issue:
                issues.append(issue)
        for keyword, weak in LIST_KEYWORDS.items():
            issue = self._check_algorithms(cfg.first(keyword), keyword, weak)
            if issue:
                issues.append(issue)
        if not any(cfg.first(k) for k in self.ACCESS_LISTS):
            issues.append(
                SshdIssue(
                    check_id="GVA-SSH-021",
                    title="No AllowUsers/AllowGroups restriction",
                    directive="AllowUsers",
                    observed="not set",
                    expected="an explicit list of who may log in",
                    severity=Severity.INFO,
                    defaulted=True,
                )
            )
        issues.extend(self._match_overrides(cfg))
        return issues

    def _check_global(self, cfg: SshdConfig, check: SshdCheck) -> SshdIssue | None:
        directive = cfg.first(check.keyword)
        if directive is None and check.default is None:
            return None
        value = directive.value if directive else str(check.default)
        if check.good(value):
            return None
        return SshdIssue(
            check_id=check.check_id,
            title=check.title,
            directive=check.keyword,
            observed=value,
            expected=check.expected,
            severity=check.severity_by_value.get(value.lower(), check.severity),
            defaulted=directive is None,
            source_lines=[directive.line_no] if directive else [],
        )

    def _check_algorithms(
        self, directive: SshdDirective | None, keyword: str, weak: tuple[str, ...]
    ) -> SshdIssue | None:
        if directive is None:
            return None
        value = directive.value
        items = [i.strip() for i in value.lstrip("+-^").split(",") if i.strip()]
        # A leading "-" removes algorithms, which can only make the list stronger.
        bad = [] if value.startswith("-") else [i for i in items if any(w in i.lower() for w in weak)]
        if not bad:
            return None
        return SshdIssue(
            check_id=self.ALGORITHM_IDS[keyword],
            title=f"Weak {keyword} are enabled",
            directive=keyword,
            observed=", ".join(bad),
            expected="no CBC, RC4, 3DES, MD5 or SHA-1 based algorithms",
            severity=Severity.MEDIUM,
            source_lines=[directive.line_no],
        )

    def _match_overrides(self, cfg: SshdConfig) -> list[SshdIssue]:
        by_keyword = {c.keyword: c for c in self.CHECKS}
        issues: list[SshdIssue] = []
        for block in cfg.matches:
            for d in block.directives:
                check = by_keyword.get(d.keyword)
                if check is None or check.good(d.value):
                    continue
                issues.append(
                    SshdIssue(
                        check_id="GVA-SSH-030",
                        title=f"Match block weakens {d.keyword}",
                        directive=d.keyword,
                        observed=f"{d.value} (for Match {block.criteria})",
                        expected=check.expected,
                        severity=check.severity_by_value.get(d.value.lower(), check.severity),
                        source_lines=[block.line_no, d.line_no],
                    )
                )
        return issues
