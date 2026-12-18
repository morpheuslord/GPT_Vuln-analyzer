"""The hashes report says what was read, by type, what was skipped and which lookups ran; never a secret."""

from __future__ import annotations

import hashlib
from pathlib import Path

from gva.tools.hashes.tool import HashesInput, HashesTool
from tests.tools.progress_recorder import null_ctx


def md5(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()


async def coverage(**kwargs: object):  # type: ignore[no-untyped-def]
    tool = HashesTool()
    raw = await tool.collect(HashesInput(**kwargs), null_ctx())  # type: ignore[arg-type]
    return tool.analyse(raw).coverage


def items(cov) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.label: i.value for i in cov.items}


async def test_hashes_by_type_skipped_lines_and_no_lookups(tmp_path: Path) -> None:
    hashes = tmp_path / "h.txt"
    lines = [md5("pw1"), md5("pw2"), sha1("pw3"), "$2b$12$" + "a" * 53, "not a hash !!", "root:!:19000::::::"]
    hashes.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cov = await coverage(hashes_file=hashes)
    found = items(cov)
    assert found["hash file"] == f"h.txt ({hashes.stat().st_size} B, 6 lines)"
    assert found["hash entries read"] == "5"
    assert found["hashes by type"] == "md5 (2), bcrypt (1), sha1 (1)"
    assert found["lines skipped"] == "1 (1 unrecognised)"
    assert found["locked or disabled accounts"] == "1"
    assert found["lookups"].startswith("none: no wordlist audit requested; no online lookups")
    assert "4 recognised" in cov.summary and "1 not recognised" in cov.summary
    assert cov.sample[:2] == ["line 1: md5", "line 2: md5"]
    assert any(line.startswith("line 4: bcrypt cost=12") for line in cov.sample)
    blob = cov.model_dump_json()
    assert md5("pw1") not in blob and "a" * 53 not in blob


async def test_wordlist_audit_counts_lookups_and_matches(tmp_path: Path) -> None:
    hashes = tmp_path / "h.txt"
    hashes.write_text(f"{md5('letmein')}\n{sha1('nottheword')}\n", encoding="utf-8")
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("letmein\npassword\n", encoding="utf-8")
    cov = await coverage(hashes_file=hashes, audit_wordlist=wordlist, i_own_these_hashes=True)
    found = items(cov)
    assert found["lookups"].startswith("local wordlist audit with words.txt: 2 words tried against 2 hashes")
    assert found["matches"] == "1 found in the wordlist"
    assert "letmein" not in cov.model_dump_json()


async def test_passwords_file_and_empty_input(tmp_path: Path) -> None:
    passwords = tmp_path / "p.txt"
    passwords.write_text("hunter2\ncorrect horse battery staple\n", encoding="utf-8")
    cov = await coverage(passwords_file=passwords)
    assert items(cov)["passwords rated"] == "2"
    assert "hunter2" not in cov.model_dump_json()
    empty = tmp_path / "e.txt"
    empty.write_text("# nothing here\n", encoding="utf-8")
    assert (await coverage(hashes_file=empty)).empty_reason == "the input held no hash entries or passwords to check"
