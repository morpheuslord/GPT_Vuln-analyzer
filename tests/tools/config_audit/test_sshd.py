from pathlib import Path

from gva.core.evidence import Severity
from gva.tools.config_audit.sshd import SshdAuditor, SshdParser

FIXTURES = Path(__file__).parents[2] / "fixtures" / "config"


def audit(text: str):
    return SshdAuditor().audit(SshdParser().parse(text))


def ids(issues):
    return {i.check_id for i in issues}


def test_good_config_no_issues_except_info():
    issues = audit((FIXTURES / "sshd_config.good").read_text())
    assert [i for i in issues if i.severity > Severity.INFO] == []


def test_weak_config_flags_expected_ids():
    issues = audit((FIXTURES / "sshd_config.weak").read_text())
    assert {"GVA-SSH-001", "GVA-SSH-002", "GVA-SSH-003", "GVA-SSH-006", "GVA-SSH-007", "GVA-SSH-011"} <= ids(issues)
    assert {"GVA-SSH-018", "GVA-SSH-019", "GVA-SSH-030"} <= ids(issues)
    root = next(i for i in issues if i.check_id == "GVA-SSH-001")
    assert root.severity == Severity.HIGH and root.source_lines == [1] and not root.defaulted


def test_first_value_wins():
    issues = audit("PermitRootLogin no\nPermitRootLogin yes\n")
    assert "GVA-SSH-001" not in ids(issues)


def test_match_block_override_flagged():
    issues = audit("PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\n")
    override = next(i for i in issues if i.check_id == "GVA-SSH-030")
    assert override.directive == "passwordauthentication" and override.source_lines == [2, 3]
    assert "GVA-SSH-002" not in ids(issues)


def test_defaults_marked_defaulted():
    issues = audit("Port 22\n")
    password = next(i for i in issues if i.check_id == "GVA-SSH-002")
    assert password.defaulted and password.observed == "yes"
    assert "GVA-SSH-003" not in ids(issues)  # the default for empty passwords is already safe


def test_include_reported_skipped():
    cfg = SshdParser().parse("Include /etc/ssh/sshd_config.d/*.conf\n")
    assert len(cfg.skipped) == 1 and cfg.globals == []


def test_weak_algorithm_lists_with_plus_minus_prefix():
    assert "GVA-SSH-018" in ids(audit("Ciphers +aes128-cbc\n"))
    assert "GVA-SSH-018" not in ids(audit("Ciphers -3des-cbc,-aes128-cbc\n"))
    assert "GVA-SSH-020" in ids(audit("KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256\n"))


def test_garbage_numeric_values():
    for value in ("abc", "-1", "99999999999", ""):
        issues = audit(f"MaxAuthTries {value}\nLoginGraceTime {value}\n")
        assert "GVA-SSH-006" in ids(issues)
    assert "GVA-SSH-007" in ids(audit("LoginGraceTime 0\n"))
    assert "GVA-SSH-007" not in ids(audit("LoginGraceTime 1m\n"))


def test_empty_and_binary():
    assert SshdParser().parse("").globals == []
    cfg = SshdParser().parse("\x00\x01\x02\n=\n   \n#only comment\nPort\n")
    assert isinstance(cfg.warnings, list)
    assert audit("\x00\xff\xfe") is not None


def test_case_insensitive_keywords_and_equals_form():
    issues = audit("permitrootlogin=yes\nPASSWORDAUTHENTICATION no\n")
    assert "GVA-SSH-001" in ids(issues) and "GVA-SSH-002" not in ids(issues)


def test_protocol_1_is_critical():
    issue = next(i for i in audit("Protocol 1\n") if i.check_id == "GVA-SSH-017")
    assert issue.severity == Severity.CRITICAL


def test_allow_list_suppresses_info():
    assert "GVA-SSH-021" in ids(audit("Port 22\n"))
    assert "GVA-SSH-021" not in ids(audit("AllowUsers alice\n"))


def test_usepam_checked_and_defaulted():
    defaulted = next(i for i in audit("Port 22\n") if i.check_id == "GVA-SSH-022")
    assert defaulted.defaulted and defaulted.observed == "no"
    assert "GVA-SSH-022" not in ids(audit("UsePAM yes\n"))


def test_huge_values_are_capped():
    cfg = SshdParser().parse("Banner " + "x" * 100_000 + "\nMatch User " + "u" * 10_000 + "\n  X11Forwarding yes\n")
    assert len(cfg.first("banner").value) <= 1024
    override = next(i for i in SshdAuditor().audit(cfg) if i.check_id == "GVA-SSH-030")
    assert len(override.observed) < 300
