import hashlib

import pytest

from gva.core.evidence import DeterministicReport, Fact, Severity
from gva.errors import ConfigError
from gva.tools.hashes.evidence import HashEvidenceBuilder
from gva.tools.hashes.tool import HashesInput, HashesTool
from tests.tools.progress_recorder import null_ctx

BCRYPT_LOW = "$2b$08$" + "a" * 53


def md5(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


async def run(**kwargs):
    tool = HashesTool()
    raw = await tool.collect(HashesInput(**kwargs), null_ctx())
    return tool, raw, tool.analyse(raw)


def write(tmp_path, name, lines):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def rule_ids(report):
    return {f.rule_id for f in report.findings}


def test_input_combinations_validated(tmp_path):
    with pytest.raises(ValueError, match="hashes_file"):
        HashesInput()
    words = write(tmp_path, "w.txt", ["a"])
    hashes = write(tmp_path, "h.txt", [md5("a")])
    with pytest.raises(ValueError, match="you own"):
        HashesInput(hashes_file=hashes, audit_wordlist=words)
    with pytest.raises(ValueError, match="needs hashes_file"):
        HashesInput(passwords_file=words, audit_wordlist=words, i_own_these_hashes=True)
    with pytest.raises(ValueError):
        HashesInput(hashes_file=hashes, workers=0)


async def test_missing_and_directory_inputs(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        await run(hashes_file=tmp_path / "nope.txt")
    with pytest.raises(ConfigError, match="not a regular file"):
        await run(passwords_file=tmp_path)


async def test_findings_for_unsalted_md5_and_low_cost_bcrypt(tmp_path):
    path = write(tmp_path, "h.txt", [md5("one"), md5("two"), BCRYPT_LOW])
    _, _, report = await run(hashes_file=path)
    assert {"GVA-HASH-001", "GVA-HASH-002", "GVA-HASH-003"} <= rule_ids(report)
    known = {f.fact_id for f in report.facts}
    assert all(set(f.fact_refs) <= known for f in report.findings)
    summary = report.fact("summary").value
    assert summary["entries"] == 3 and summary["schemes"] == {"md5": 2, "bcrypt": 1}


async def test_aggregation_counts_and_location_cap(tmp_path):
    path = write(tmp_path, "h.txt", [md5(f"user{n}") for n in range(120)])
    _, _, report = await run(hashes_file=path)
    group = next(f for f in report.facts if f.kind == "hash.group" and f.value["rule"] == "GVA-HASH-001")
    assert group.value["count"] == 120 and len(group.value["lines"]) == 50 and group.value["more"] == 70
    assert len([f for f in report.findings if f.rule_id == "GVA-HASH-001"]) == 1


async def test_duplicate_hash_groups(tmp_path):
    path = write(tmp_path, "h.txt", [md5("same"), md5("same"), md5("other")])
    _, _, report = await run(hashes_file=path)
    dup = report.fact("duplicates").value
    assert dup["entries"] == 2 and dup["largest_group"] == 2
    assert "GVA-HASH-007" in rule_ids(report)


async def test_unrecognised_lines_counted_not_listed(tmp_path):
    path = write(tmp_path, "h.txt", ["not a hash at all", "zz", md5("ok")])
    _, _, report = await run(hashes_file=path)
    assert any("2 line(s) were not recognised" in w for w in report.warnings)
    assert "not a hash at all" not in report.model_dump_json()


async def test_empty_binary_and_locked_only_files(tmp_path):
    for name, content in (("empty", ""), ("bin", "\x00\x01\x02\xff"), ("locked", "root:!:1::::::\ndaemon:*:1::::::")):
        path = tmp_path / name
        path.write_bytes(content.encode("latin-1"))
        _, _, report = await run(hashes_file=path)
        assert not report.findings and report.facts[0].kind == "hash.summary"
    assert report.fact("summary").value["locked"] == 2


async def test_ten_thousand_lines_is_fast_enough(tmp_path):
    path = write(tmp_path, "big.txt", [md5(str(n)) for n in range(10_000)])
    _, _, report = await run(hashes_file=path)
    assert report.fact("summary").value["recognised"] == 10_000


async def test_audit_finds_listed_password_and_reports_numbers_only(tmp_path):
    hashes = write(tmp_path, "h.txt", [md5("password"), md5("Zx9-long-unguessable-phrase")])
    words = write(tmp_path, "w.txt", ["letmein", "password"])
    _, _, report = await run(hashes_file=hashes, audit_wordlist=words, i_own_these_hashes=True)
    audit = report.fact("audit").value
    assert audit["audited"] == 2 and audit["cracked"] == 1 and audit["lines"] == [1]
    finding = next(f for f in report.findings if f.rule_id == "GVA-HASH-010")
    assert finding.severity == Severity.CRITICAL


async def test_plaintext_file_mode_rates_without_leaking(tmp_path):
    path = write(tmp_path, "p.txt", ["password", "Tr0ub4dor&3-secret-LEAKCANARY", "correct horse battery staple"])
    _, _, report = await run(passwords_file=path)
    assert {"GVA-PW-001", "GVA-PW-002", "GVA-PW-010"} <= rule_ids(report)
    assert "LEAKCANARY" not in report.model_dump_json()
    group = next(f for f in report.facts if f.value.get("rule") == "GVA-PW-002")
    assert group.value["lines"] == [1]


async def test_canary_never_leaks(tmp_path, quarantine):
    password = "Canary-PW-77!"
    digest = md5(password)
    salted = "$6$CanarySalt$" + "q" * 86
    hashes = write(tmp_path, "shadow", [f"canaryuser:{digest}:19000:0:99999:7:::", f"canarysalty:{salted}:1:::::"])
    plain = write(tmp_path, "plain.txt", [password])
    words = write(tmp_path, "words.txt", ["one", password])
    tool, raw, report = await run(
        hashes_file=hashes, passwords_file=plain, audit_wordlist=words, i_own_these_hashes=True
    )
    pack, extra = tool.evidence_pack(report, raw, quarantine)
    canaries = [password, digest, "canaryuser", "canarysalty", "CanarySalt", "q" * 30]
    for blob in (raw.model_dump_json(), report.model_dump_json(), pack.model_dump_json(), repr(raw), repr(report),
                 repr(pack), str(extra)):  # fmt: skip
        for canary in canaries:
            assert canary not in blob, canary
    with pytest.raises(ConfigError) as err:
        await run(hashes_file=tmp_path / "canaryuser-missing")
    assert digest not in str(err.value)


def test_evidence_sanitiser_drops_unknown_keys_and_hex_blobs():
    fact = Fact(
        fact_id="x", kind="hash.group", subject="md5", source="hashes", raw_span="leak",
        value={"count": 3, "hash": "abc", "scheme": "md5", "file": "a" * 40, "lines": [1, 2], "params": {"m": 5}},
    )  # fmt: skip
    report = DeterministicReport(tool="hashes", subject="s", facts=[fact], findings=[])
    cleaned = HashEvidenceBuilder().sanitise(report).facts[0]
    assert cleaned.value == {"count": 3, "scheme": "md5", "file": "", "lines": [1, 2], "params": {"m": 5}}
    assert cleaned.raw_span is None


def test_spec_and_recheck():
    tool = HashesTool()
    assert tool.spec.name == "hashes" and tool.spec.tier.value == "passive"
    assert tool.llm_tools(None, None) == []
    assert "Do not guess" in tool.instructions()


async def test_file_size_cap_counts_bytes_read(tmp_path, monkeypatch):
    from gva.tools.hashes import observe

    monkeypatch.setattr(observe, "MAX_HASH_FILE", 64)
    path = write(tmp_path, "h.txt", [md5(str(n)) for n in range(5)])
    with pytest.raises(ConfigError, match="larger than"):
        await run(hashes_file=path)


async def test_entries_past_the_cap_are_counted_in_checks_skipped(tmp_path, monkeypatch):
    from gva.tools.hashes import identify

    monkeypatch.setattr(identify, "MAX_ENTRIES", 2)
    path = write(tmp_path, "h.txt", [md5(str(n)) for n in range(5)])
    _, _, report = await run(hashes_file=path)
    assert report.fact("summary").value["recognised"] == 2
    assert any("3 hash line(s)" in s for s in report.checks_skipped)
