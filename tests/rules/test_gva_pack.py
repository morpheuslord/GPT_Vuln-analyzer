"""The bundled GVA rule pack: the 17 triage rules as native rule files, plus the moved Sigma rules.

These checks read the files directly so they hold whichever loader reads them: every native rule
must fit ``RuleSpec``, use only fields of the GVA taxonomy, keep its old id, title and defaults,
and the Sigma rules must still be where ``SigmaDetector`` looks for them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from gva.core.evidence import Severity
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import Correlation, CorrelationType, Provenance, RuleFormat, RuleSpec
from tests.rules.compiler_fakes import login, web
from tests.rules.engine_fakes import build, engine_for, log_for, make_store

PACK = Path(__file__).resolve().parents[2] / "src" / "gva" / "data" / "rules" / "gva"
FAMILIES = ("network", "web", "dns", "auth", "app")
NATIVE_FILES = sorted(p for family in FAMILIES for p in (PACK / family).glob("*.yml"))
SIGMA_FILES = sorted((PACK / "sigma").rglob("*.yml"))

# The GVA log source taxonomy, per category (plan, Task 4).
TAXONOMY: dict[str, set[str]] = {
    "network": {"format", "src", "dst", "dport", "action", "state", "bytes", "denied", "accepted",
               "dst_is_public", "src_is_public", "src_is_private"},
    "web": {"format", "src", "code", "path", "target", "ua", "host", "web_host", "method"},
    "dns": {"format", "src", "query", "rcode", "base_domain", "label_entropy", "longest_label", "label_count"},
    "auth": {"outcome", "user", "ip", "actor", "format", "message"},
    "app": {"format", "source", "message", "is_error", "severity_id"},
}  # fmt: skip

# Snapshot of what the old triage rules took as defaults: (family, title, level, window, bands).
OLD_DEFAULTS: dict[str, tuple[str, str, int | None, dict[str, int] | None]] = {
    "GVA-ING-020": ("network", "Burst of refused connections from one source", 300, {"medium": 50, "high": 500}),
    "GVA-ING-021": ("network", "Port scan of one host", 300, {"medium": 20, "high": 100}),
    "GVA-ING-022": ("network", "Host sweep on one port", 300, {"medium": 20, "high": 100}),
    "GVA-ING-023": ("network", "Admin or database port reachable from the internet", None, None),
    "GVA-ING-024": ("network", "Large transfer from an internal host to the internet", None,
                    {"medium": 1_000_000_000, "high": 10_000_000_000}),
    "GVA-ING-030": ("web", "Web content scanning", 300, {"medium": 50, "high": 500}),
    "GVA-ING-031": ("web", "Burst of 401/403 responses for one client", 300, {"medium": 20, "high": 200}),
    "GVA-ING-032": ("web", "Attack pattern in requested URL", None, None),
    "GVA-ING-033": ("web", "Spike of 5xx server errors", 300, {"medium": 50, "high": 500}),
    "GVA-ING-034": ("web", "Known scanner user agent", None, None),
    "GVA-ING-040": ("dns", "Possible DNS tunnelling or exfiltration", None, {"medium": 10, "high": 100}),
    "GVA-ING-041": ("dns", "Burst of failed DNS lookups", 300, {"medium": 100, "high": 1000}),
    "GVA-ING-050": ("auth", "Brute-force sign-in attempts", 300, {"medium": 10, "high": 100}),
    "GVA-ING-051": ("auth", "Password spraying", 3600, {"high": 10}),
    "GVA-ING-052": ("auth", "Successful sign-in after repeated failures", 3600, {"high": 1}),
    "GVA-ING-060": ("app", "Spike of application errors", 300, {"medium": 50, "high": 500}),
    "GVA-ING-061": ("app", "Security-relevant log message", None, None),
}  # fmt: skip

OLD_ADMIN_PORTS = [22, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]
OLD_PATTERN_NAMES = {
    "GVA-ING-032": {
        "sql_injection",
        "path_traversal",
        "xss",
        "log4shell",
        "command_injection",
        "sensitive_file",
        "ssrf_metadata",
    },
    "GVA-ING-061": {
        "sql_error",
        "invalid_token",
        "deserialization",
        "privilege",
        "account_change",
        "crash",
        "web_attack",
        "log_cleared",
    },
}


def read(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def to_spec(path: Path) -> RuleSpec:
    """Build a RuleSpec the way the native loader will: drop ``gva`` and add provenance."""
    data = read(path)
    data.pop("gva")
    data["local_id"] = data["id"]
    data["level"] = Severity.parse(data["level"])
    provenance = Provenance(
        source_id="gva", source_name="GVA rule pack", license="MIT", credit="GVA",
        path=path.relative_to(PACK).as_posix(), format=RuleFormat.NATIVE,
    )  # fmt: skip
    return RuleSpec.model_validate({**data, "provenance": provenance})


def used_fields(data: dict[str, Any]) -> set[str]:
    """Every field a rule reads: selection keys without modifiers, grouping and correlation fields."""
    names: set[str] = set()
    for key, block in data["detection"].items():
        if key == "condition":
            continue
        for item in block if isinstance(block, list) else [block]:
            names.update(str(field).split("|")[0] for field in item)
    corr = data.get("correlation") or {}
    names.update(corr.get("group_by", []))
    names.update([corr["field"]] if corr.get("field") else [])
    names.update(data.get("subject_fields", []))
    return names - {None}


@pytest.fixture(scope="module")
def specs() -> dict[str, RuleSpec]:
    return {spec.id: spec for spec in map(to_spec, NATIVE_FILES)}


def test_pack_has_exactly_the_17_triage_rules(specs: dict[str, RuleSpec]) -> None:
    assert set(specs) == set(OLD_DEFAULTS)
    assert len(NATIVE_FILES) == 17


def test_every_file_is_native_and_ids_match(specs: dict[str, RuleSpec]) -> None:
    for path in NATIVE_FILES:
        data = read(path)
        assert data["gva"] == 1, path.name
        assert "local_id" not in data, path.name
        assert "provenance" not in data, path.name
        assert path.name.startswith(data["id"].lower().replace("-", "_")), path.name
    assert len({p.name for p in NATIVE_FILES}) == 17


def test_files_live_in_their_family_folder(specs: dict[str, RuleSpec]) -> None:
    for path in NATIVE_FILES:
        data = read(path)
        assert path.parent.name == data["family"] == data["logsource"]["category"], path.name
        assert data["logsource"]["product"] == "gva"


def test_titles_families_and_defaults_match_the_old_rules(specs: dict[str, RuleSpec]) -> None:
    for rule_id, (family, title, window, bands) in OLD_DEFAULTS.items():
        spec = specs[rule_id]
        assert (spec.family, spec.title) == (family, title)
        if window is None and bands is None:
            continue
        assert spec.correlation is not None, rule_id
        assert spec.correlation.bands == bands, rule_id
        if window is not None:
            assert spec.correlation.timespan_s == window, rule_id


def test_uncorrelated_rules_have_no_correlation(specs: dict[str, RuleSpec]) -> None:
    plain = {"GVA-ING-023", "GVA-ING-032", "GVA-ING-034", "GVA-ING-061"}
    assert {i for i, s in specs.items() if s.correlation is None} == plain
    for rule_id in plain:
        assert specs[rule_id].subject_fields, f"{rule_id} needs a subject"


def test_correlation_kinds(specs: dict[str, RuleSpec]) -> None:
    kinds = {i: s.correlation.type for i, s in specs.items() if s.correlation}
    assert kinds["GVA-ING-021"] is CorrelationType.VALUE_COUNT
    assert kinds["GVA-ING-022"] is CorrelationType.VALUE_COUNT
    assert kinds["GVA-ING-024"] is CorrelationType.VALUE_SUM
    assert kinds["GVA-ING-040"] is CorrelationType.VALUE_COUNT
    assert kinds["GVA-ING-051"] is CorrelationType.VALUE_COUNT
    assert kinds["GVA-ING-052"] is CorrelationType.TEMPORAL
    assert kinds["GVA-ING-020"] is CorrelationType.EVENT_COUNT
    corr = specs["GVA-ING-052"].correlation
    assert corr is not None and corr.sequence[-1] == "signed_in" and corr.sequence.count("failed") == 5


def test_attack_ids_match_the_old_rules(specs: dict[str, RuleSpec]) -> None:
    expected = {
        "GVA-ING-020": ["T1046"], "GVA-ING-021": ["T1046"], "GVA-ING-022": ["T1046", "T1018"],
        "GVA-ING-023": ["T1133", "T1190"], "GVA-ING-024": ["T1048"], "GVA-ING-030": ["T1595.003"],
        "GVA-ING-031": ["T1110"], "GVA-ING-032": ["T1190"], "GVA-ING-033": [], "GVA-ING-034": ["T1595.002"],
        "GVA-ING-040": ["T1071.004", "T1048.003"], "GVA-ING-041": ["T1568.002"], "GVA-ING-050": ["T1110.001"],
        "GVA-ING-051": ["T1110.003"], "GVA-ING-052": ["T1110", "T1078"], "GVA-ING-060": [], "GVA-ING-061": [],
    }  # fmt: skip
    for rule_id, attack in expected.items():
        assert specs[rule_id].attack == attack, rule_id
        for technique in attack:
            assert f"attack.{technique.lower()}" in specs[rule_id].tags, rule_id


def test_every_field_is_in_the_gva_taxonomy() -> None:
    for path in NATIVE_FILES:
        data = read(path)
        unknown = used_fields(data) - TAXONOMY[data["logsource"]["category"]]
        assert not unknown, f"{path.name} uses fields outside the taxonomy: {sorted(unknown)}"


def test_detection_conditions_name_real_selections() -> None:
    for path in NATIVE_FILES:
        data = read(path)
        names = {k for k in data["detection"] if k != "condition"}
        assert names, path.name
        corr = data.get("correlation") or {}
        assert set(corr.get("sequence", [])) <= names, path.name
        condition = data["detection"]["condition"]
        words = set(re.findall(r"[a-z_][a-z0-9_]*", condition)) - {"and", "or", "not", "of", "them", "all", "1"}
        assert words <= names, f"{path.name}: condition names {sorted(words - names)}"


def test_admin_ports_and_pattern_names_are_kept(specs: dict[str, RuleSpec]) -> None:
    assert specs["GVA-ING-023"].detection["selection"]["dport"] == OLD_ADMIN_PORTS
    for rule_id, names in OLD_PATTERN_NAMES.items():
        assert names <= {k for k in specs[rule_id].detection if k != "condition"}


def test_scanner_agent_list_is_complete(specs: dict[str, RuleSpec]) -> None:
    agents = specs["GVA-ING-034"].detection["selection"]["ua|contains"]
    assert len(agents) == 27 and len(set(agents)) == 27
    assert {"sqlmap", "nikto", "nuclei", "httpx", "arachni"} <= set(agents)
    assert all(agent == agent.lower() for agent in agents)


def test_regexes_compile_and_catch_their_examples(specs: dict[str, RuleSpec]) -> None:
    web = specs["GVA-ING-032"].detection
    cases = {
        "sql_injection": ("/p?id=1 UNION SELECT password", "/p?id=17"),
        "path_traversal": ("/../../etc/passwd", "/a/b/c"),
        "xss": ("/?q=<script>alert(1)", "/?q=hello"),
        "log4shell": ("/?x=${jndi:ldap://e/a}", "/?x=${HOME}"),
        "command_injection": ("/?c=1;cat /etc/hosts", "/?c=cat"),
        "sensitive_file": ("/.env", "/environment"),
        "ssrf_metadata": ("/?u=http://169.254.169.254/", "/?u=http://example.com/"),
    }
    for name, (bad, good) in cases.items():
        pattern = re.compile(web[name]["target|re"])
        assert pattern.search(bad), name
        assert not pattern.search(good), name
    app = specs["GVA-ING-061"].detection
    for name, block in app.items():
        if name != "condition":
            patterns = block["message|re"]
            for pattern in patterns if isinstance(patterns, list) else [patterns]:
                assert len(pattern) < 1000
                re.compile(pattern)
    assert re.search(app["log_cleared"]["message|re"], 'EventID": 1102')
    assert re.search(app["privilege"]["message|re"], "sudo: user NOT in sudoers")
    assert not re.search(app["sql_error"]["message|re"], "all is well")


def test_levels_are_valid_and_bands_fit(specs: dict[str, RuleSpec]) -> None:
    for spec in specs.values():
        assert spec.level >= Severity.LOW
        if spec.correlation:
            assert spec.correlation.severity_for(1) is not None or min(spec.correlation.bands.values()) > 1
            assert max(Severity.parse(n) for n in spec.correlation.bands) == spec.level, spec.id


def test_escalations_restore_the_old_severities(specs: dict[str, RuleSpec]) -> None:
    web = specs["GVA-ING-032"]
    assert [(e.selection, e.level) for e in web.escalations] == [("served", "high")]
    assert "served" not in web.detection["condition"]
    app = specs["GVA-ING-061"]
    assert app.level is Severity.LOW
    assert {e.selection: e.level for e in app.escalations} == {"sev_medium": "medium", "sev_high": "high"}
    old = {"sql_error": "medium", "invalid_token": "low", "deserialization": "medium", "privilege": "high",
           "account_change": "medium", "crash": "low", "web_attack": "medium", "log_cleared": "high"}  # fmt: skip
    for name, level in old.items():
        group = {"low": None, "medium": "sev_medium", "high": "sev_high"}[level]
        if group:
            assert app.detection[name]["message|re"] in app.detection[group]["message|re"], name


def test_exposed_admin_port_keeps_the_gcp_no_action_case(specs: dict[str, RuleSpec]) -> None:
    det = specs["GVA-ING-023"].detection
    assert det["unlogged_action"] == {"action": None, "format": "gcp_vpc_flow"}
    assert det["accepted_flow"] == {"accepted": True}


def test_pack_loads_through_the_registry_with_no_skips() -> None:
    provenance = Provenance(
        source_id="gva", source_name="GVA rule pack", license="MIT", credit="GVA", format=RuleFormat.NATIVE
    )
    result = LoaderRegistry().load_dir(PACK, provenance)
    assert result.skipped == []
    ids = {spec.id for spec in result.rules}
    assert set(OLD_DEFAULTS) <= ids
    native = {spec.id for spec in result.rules if spec.provenance.format is RuleFormat.NATIVE}
    assert native == set(OLD_DEFAULTS)
    assert len(result.rules) == 17 + len(SIGMA_FILES)
    assert len(ids) == len(result.rules)


def test_hostile_changes_to_a_rule_are_refused(specs: dict[str, RuleSpec]) -> None:
    data = read(NATIVE_FILES[0])
    data.pop("gva")
    prov = specs["GVA-ING-020"].provenance
    with pytest.raises(ValueError):
        RuleSpec.model_validate({**data, "detection": {"selection": {}}, "provenance": prov})
    with pytest.raises(ValueError):
        Correlation.model_validate({**data["correlation"], "bands": {"medium": 0}})
    with pytest.raises(ValueError):
        Correlation.model_validate({**data["correlation"], "type": "value_count", "field": None})


def test_sigma_rules_moved_and_the_old_folder_is_gone() -> None:
    assert len(SIGMA_FILES) == 17
    assert {p.parent.name for p in SIGMA_FILES} == {"aws", "azure", "gcp"}
    assert not (PACK.parents[1] / "sigma").exists()
    for path in SIGMA_FILES:
        sigma = read(path)
        assert "gva" not in sigma and sigma["logsource"]["product"] in {"aws", "azure", "gcp"}


def test_readme_moved_with_the_pack() -> None:
    text = (PACK / "README.md").read_text(encoding="utf-8")
    assert "GVA-ING-020" in text and "sigma/" in text
    assert (PACK.parent / "__init__.py").read_text(encoding="utf-8").strip().startswith('"""Rule data')


# -- grouping parity with the old Python rules: a missing IP or host still names a subject ----------------


def run_pack(tmp_path: Path, records: list[Any]) -> list[tuple[str, str, str]]:
    """(rule id, subject, severity) of every hit of the bundled pack over ``records``, sorted."""
    catalogue = build(tmp_path)
    with make_store(tmp_path, records) as store:
        found = engine_for(catalogue, log_for(tmp_path)).run(store)
    return sorted((hit.rule_id, hit.subject, hit.severity.name) for hit in found)


def sign_in(index: int, seconds: float, user: str | None, ip: str | None, ok: bool = False) -> Any:
    """An app-log sign-in line; the IP and user are left out of the text when None."""
    if ip is not None:
        return login(index, seconds, ok, ip, user or "bob")
    text = f"login {'ok' if ok else 'failed'}" + (f" user={user}" if user else "")
    record = login(index, seconds, ok)
    return record.model_copy(
        update=dict(raw=json.dumps({"message": text}), ocsf=json.dumps({"message": text}), line=text)
    )


def server_errors(start: int, count: int, fmt: str, host: str | None = None) -> list[Any]:
    rows = []
    for i in range(count):
        extra = {"http_request": {"http_method": "GET", "url": {"path": "/x", "hostname": host}}} if host else {}
        rows.append(web(start + i, i, "198.51.100.4", 502, **extra).model_copy(update={"format": fmt}))
    return rows


def only(found: list[tuple[str, str, str]], rule_id: str) -> list[tuple[str, str]]:
    return [(subject, level) for rid, subject, level in found if rid == rule_id]


def test_brute_force_groups_ip_less_failures_by_user(tmp_path: Path) -> None:
    rows = [sign_in(i, i, "alice", None) for i in range(12)] + [sign_in(100 + i, i, "bob", None) for i in range(12)]
    assert only(run_pack(tmp_path, rows), "GVA-ING-050") == [("user alice", "MEDIUM"), ("user bob", "MEDIUM")]


def test_brute_force_does_not_pool_users_below_the_band(tmp_path: Path) -> None:
    rows = [sign_in(i, i, "alice", None) for i in range(6)] + [sign_in(100 + i, i, "bob", None) for i in range(6)]
    assert only(run_pack(tmp_path, rows), "GVA-ING-050") == []


def test_brute_force_prefers_the_ip_and_drops_rows_naming_nobody(tmp_path: Path) -> None:
    rows = [sign_in(i, i, "u", "192.0.2.50") for i in range(12)] + [sign_in(100 + i, i, None, None) for i in range(30)]
    assert only(run_pack(tmp_path, rows), "GVA-ING-050") == [("192.0.2.50", "MEDIUM")]


def test_success_after_failures_ignores_ip_less_sign_ins(tmp_path: Path) -> None:
    rows = [sign_in(i, i, "alice", None) for i in range(6)] + [sign_in(50, 30, "alice", None, ok=True)]
    assert only(run_pack(tmp_path, rows), "GVA-ING-052") == []
    rows = [sign_in(i, i, "alice", "192.0.2.9") for i in range(6)] + [sign_in(50, 30, "alice", "192.0.2.9", ok=True)]
    assert only(run_pack(tmp_path, rows), "GVA-ING-052") == [("192.0.2.9", "HIGH")]


def test_server_errors_group_host_less_requests_by_log_format(tmp_path: Path) -> None:
    rows = server_errors(0, 60, "web_access") + server_errors(1000, 60, "alb")
    assert only(run_pack(tmp_path, rows), "GVA-ING-033") == [("alb", "MEDIUM"), ("web_access", "MEDIUM")]


def test_server_errors_do_not_pool_formats_below_the_band(tmp_path: Path) -> None:
    rows = server_errors(0, 30, "web_access") + server_errors(1000, 30, "alb")
    assert only(run_pack(tmp_path, rows), "GVA-ING-033") == []


def test_server_errors_prefer_the_host_when_logged(tmp_path: Path) -> None:
    rows = server_errors(0, 60, "web_access", host="shop.example.com") + server_errors(1000, 60, "alb")
    assert only(run_pack(tmp_path, rows), "GVA-ING-033") == [("alb", "MEDIUM"), ("shop.example.com", "MEDIUM")]
