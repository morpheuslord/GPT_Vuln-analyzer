"""Log triage helpers: the family queries and small functions the rule engine reads through.

The rules themselves are rule files (the bundled GVA pack in ``gva/data/rules/gva``) run by
``gva.rules.engine``. What stays here is what those rules need to read network, web, DNS, sign-in
and application records: the five family queries, sign-in recognition, address and entropy
helpers, and the settings-compat functions that turn ``[settings.triage]`` options and
``--rule-option`` / ``--disable-rule`` into rule overrides.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import math
import re
from collections import Counter
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from gva.errors import ConfigError

__all__ = ["FAMILIES", "check_settings", "core_enabled", "core_options", "parse_rule_option"]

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


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def base_domain(name: str) -> str:
    labels = [label for label in name.rstrip(".").lower().split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)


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


# -- application logs (any record with a message) --------------------------------------------

_ERROR_TEXT = re.compile(r"\b(?:ERROR|FATAL|CRITICAL|CRIT|PANIC|SEVERE|EMERG)\b|Traceback \(most recent call last\)"
                         r"|\bpanic: |Exception(?:: | in thread)|\[(?:error|crit|alert|emerg)\]")  # fmt: skip


# Rules that live in ``gva.ingest.detectors`` but take their options from the same settings.
CORE_RULES: dict[str, tuple[str, dict[str, Any]]] = {
    "GVA-ING-001": ("Burst of access-denied API errors", {"window_s": 300, "medium": 10, "high": 50}),
    "GVA-ING-002": ("Audit logging turned off", {"restart_window_s": 3600}),
    "GVA-ING-003": ("First activity from a principal (with 004 and 005: first seen)", {}),
    "sigma": ("Bundled and user Sigma rules", {}),
}


# -- settings compat -------------------------------------------------------------------------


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


# The bare ids the old triage rules had; a settings entry for one that does not exist is a typo.
LEGACY_RULE_IDS: tuple[str, ...] = (
    "GVA-ING-020", "GVA-ING-021", "GVA-ING-022", "GVA-ING-023", "GVA-ING-024",
    "GVA-ING-030", "GVA-ING-031", "GVA-ING-032", "GVA-ING-033", "GVA-ING-034",
    "GVA-ING-040", "GVA-ING-041", "GVA-ING-050", "GVA-ING-051", "GVA-ING-052",
    "GVA-ING-060", "GVA-ING-061",
)  # fmt: skip


def known_rule_ids() -> set[str]:
    return set(LEGACY_RULE_IDS) | set(CORE_RULES) | {"GVA-ING-004", "GVA-ING-005"}


def check_settings(disabled: Iterable[str], overrides: dict[str, dict[str, Any]]) -> None:
    """Refuse a mistyped GVA rule id. Other ids, globs and tags are checked against the catalogue when it is built."""
    known = known_rule_ids()
    unknown = sorted(
        name for name in (set(disabled) | set(overrides)) if name.startswith("GVA-ING-") and name not in known
    )
    if unknown:
        raise ConfigError(f"unknown rule {', '.join(unknown)}; see gva ingest --list-rules")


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
    """Is a rule that lives in ``gva.ingest.detectors`` on? ``disabled`` entries may be ids, ``gva:`` ids or globs."""
    names = {rule_id, f"gva:{rule_id}"}
    off = any(fnmatch.fnmatchcase(name, pattern) for pattern in disabled for name in names)
    return not off and overrides.get(rule_id, {}).get("enabled", True) is not False


# -- the family queries ----------------------------------------------------------------------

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


def _short(uri: str | None) -> str:
    text = uri or "(unknown)"
    return text.rsplit("/", 1)[-1][:200] or text[:200]

