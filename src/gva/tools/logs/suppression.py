"""Known false positives: rules that quiet a group but keep a record of doing so."""

from __future__ import annotations

import ipaddress
import re
import tomllib
from datetime import date
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel, ConfigDict

from gva.errors import ConfigError
from gva.tools.logs.grouping import ActionGroup


class SuppressionDecision(BaseModel):
    rule_id: str
    reason: str
    # True when a rule matched but the group carries a critical signal, so it is NOT suppressed.
    overridden: bool = False


class _Rule(BaseModel):
    """One rule; unknown match keys are an error so a typo cannot widen or silently disable it."""

    model_config = ConfigDict(extra="forbid")

    id: str
    reason: str
    expires: date | None = None
    signature_id: int | None = None
    signature_regex: str | None = None
    src_cidr: str | None = None
    program: str | None = None


class FalsePositiveList:
    """Loads the bundled rules plus an optional user file and matches groups against them."""

    DEFAULT = Path(__file__).parent / "data" / "known_fp.toml"
    BANNED_REGEX: ClassVar[set[str]] = {"", ".*", ".+", "^.*$", "^.+$", "(?s).*"}
    MAX_REGEX_LEN = 200
    # A repeated group that itself repeats or branches, such as "(a+)+" or "(a|ab)*": the shapes
    # that make Python's backtracking engine take exponential time.
    NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*|{][^)]*\)\s*[+*{]")

    MAX_FILE_BYTES = 1024 * 1024

    def __init__(self, user_file: Path | None = None, user_text: str | None = None) -> None:
        if user_file is not None:
            user_text = self.read_user_file(user_file)
        self.rules = self._load(self.DEFAULT.read_text(encoding="utf-8"), self.DEFAULT.name)
        if user_text is not None:
            self.rules += self._load(user_text, user_file.name if user_file else "suppression rules")
        self._regex = {r.id: re.compile(r.signature_regex) for r in self.rules if r.signature_regex}

    @classmethod
    def read_user_file(cls, path: Path) -> str:
        """Text of a user rule file; anything unreadable, not a regular file or oversized is a ``ConfigError``."""
        try:
            if not path.is_file():
                raise ConfigError(f"suppression rules {path.name} is not a regular file")
            if path.stat().st_size > cls.MAX_FILE_BYTES:
                raise ConfigError(f"suppression rules {path.name} is larger than {cls.MAX_FILE_BYTES} bytes")
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"cannot read suppression rules {path.name}: {type(exc).__name__}") from exc

    def _load(self, text: str, name: str) -> list[_Rule]:
        try:
            raw = tomllib.loads(text)
            rules = [
                _Rule(id=r["id"], reason=r.get("reason", ""), expires=r.get("expires"), **r["match"])
                for r in raw.get("rule", [])
            ]
        except (ValueError, KeyError, TypeError) as exc:
            raise ConfigError(f"cannot read suppression rules {name}: {exc}") from exc
        for rule in rules:
            self._validate(rule)
        return rules

    def _validate(self, rule: _Rule) -> None:
        if not any((rule.signature_id is not None, rule.signature_regex, rule.src_cidr, rule.program)):
            raise ConfigError(f"suppression rule {rule.id!r} has no match criteria")
        pattern = rule.signature_regex
        if pattern is not None:
            if (
                pattern.strip() in self.BANNED_REGEX
                or len(pattern) > self.MAX_REGEX_LEN
                or self.NESTED_QUANTIFIER.search(pattern)
            ):
                raise ConfigError(f"suppression rule {rule.id!r} has a regex that is too broad or unsafe")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigError(f"suppression rule {rule.id!r} has an invalid regex: {exc}") from exc
        if rule.src_cidr is not None:
            try:
                net = ipaddress.ip_network(rule.src_cidr, strict=False)
            except ValueError as exc:
                raise ConfigError(f"suppression rule {rule.id!r} has an invalid CIDR") from exc
            if net.prefixlen == 0:
                raise ConfigError(f"suppression rule {rule.id!r} would match every address")

    def matches(self, group: ActionGroup, as_of: date) -> SuppressionDecision | None:
        """First rule whose criteria all hold for every record in the group, or None."""
        for rule in self.rules:
            if rule.expires is not None and rule.expires < as_of:
                continue
            if self._applies(rule, group):
                protected = group.top_sev_hint == 1 or group.success_after_failure
                return SuppressionDecision(rule_id=rule.id, reason=rule.reason, overridden=protected)
        return None

    def _applies(self, rule: _Rule, g: ActionGroup) -> bool:
        """True when every value the rule looks at is known and matches.

        A list that hit its cap may hide a value the rule would not match, so it never
        counts as "all match".
        """
        looked_at = {
            "signature_ids": rule.signature_id is not None, "signatures": rule.signature_regex is not None,
            "src_ips": rule.src_cidr is not None, "programs": rule.program is not None,
        }  # fmt: skip
        if any(looked_at[name] for name in g.partial_lists if name in looked_at):
            return False
        if rule.signature_id is not None and set(g.signature_ids) != {rule.signature_id}:
            return False
        if rule.signature_regex is not None:
            regex = self._regex[rule.id]
            if not g.signatures or not all(regex.search(s[:512]) for s in g.signatures):
                return False
        if rule.src_cidr is not None:
            net = ipaddress.ip_network(rule.src_cidr, strict=False)
            if not g.src_ips or not all(self._in(ip, net) for ip in g.src_ips):
                return False
        return rule.program is None or set(g.programs) == {rule.program}

    @staticmethod
    def _in(ip: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
        try:
            return ipaddress.ip_address(ip) in net
        except ValueError:
            return False
