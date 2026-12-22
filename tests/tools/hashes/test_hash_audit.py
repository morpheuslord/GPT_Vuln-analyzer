import base64
import hashlib
import socket

import pytest

from gva.errors import ConfigError
from gva.tools.hashes import audit as audit_module
from gva.tools.hashes.audit import WordlistAuditor
from gva.tools.hashes.identify import HashEntry, HashIdentifier
from gva.tools.hashes.md4 import ntlm_hex

WORDS = [b"alpha", b"bravo", b"charlie", b"delta", b"echo"]


def wordlist(tmp_path, words=WORDS):
    path = tmp_path / "words.txt"
    path.write_bytes(b"\n".join(words) + b"\n")
    return path


def pair(raw, salt=None, hint=None):
    entry = HashEntry(line_no=1, raw=raw, salt=salt, hint=hint)
    return entry, HashIdentifier().identify(entry)[0]


def auditor(tmp_path, words=WORDS, **kwargs):
    return WordlistAuditor(wordlist(tmp_path, words), confirm_ownership=True, **kwargs)


def md5(word: bytes) -> str:
    return hashlib.md5(word, usedforsecurity=False).hexdigest()


def test_requires_ownership_confirmation(tmp_path):
    with pytest.raises(ConfigError, match="you own"):
        WordlistAuditor(wordlist(tmp_path), confirm_ownership=False)
    with pytest.raises(ConfigError):
        WordlistAuditor(wordlist(tmp_path), confirm_ownership="yes")  # type: ignore[arg-type]


def test_cracks_unsalted_md5_sha1_sha256(tmp_path):
    items = [
        pair(md5(b"charlie")),
        pair(hashlib.sha1(b"alpha", usedforsecurity=False).hexdigest()),
        pair(hashlib.sha256(b"echo").hexdigest()),
    ]
    report = auditor(tmp_path).audit(items)
    assert [report.outcomes[i].guess_rank for i in range(3)] == [3, 1, 5]
    assert all(report.outcomes[i].cracked for i in range(3))
    assert report.candidates_tried == 5 and report.stopped is None


def test_cracks_salted_prefix_and_suffix(tmp_path):
    prefix = pair(hashlib.sha256(b"NaCl" + b"bravo").hexdigest(), salt="NaCl")
    suffix = pair(hashlib.sha256(b"delta" + b"NaCl").hexdigest(), salt="NaCl")
    report = auditor(tmp_path).audit([prefix, suffix])
    assert report.outcomes[0].guess_rank == 2 and report.outcomes[1].guess_rank == 4


def test_cracks_pbkdf2_django_and_passlib_formats(tmp_path):
    raw = hashlib.pbkdf2_hmac("sha256", b"charlie", b"saltsalt", 1000)
    django = "pbkdf2_sha256$1000$saltsalt$" + base64.b64encode(raw).decode()
    salt64 = base64.b64encode(b"saltsalt").decode().rstrip("=").replace("+", ".")
    hash64 = base64.b64encode(raw).decode().rstrip("=").replace("+", ".")
    passlib = f"$pbkdf2-sha256$1000${salt64}${hash64}"
    report = auditor(tmp_path).audit([pair(django), pair(passlib)])
    assert report.outcomes[0].guess_rank == 3 and report.outcomes[1].guess_rank == 3


def test_not_found_reports_uncracked(tmp_path):
    report = auditor(tmp_path).audit([pair(md5(b"not-in-list"))])
    assert not report.outcomes[0].cracked and report.outcomes[0].skipped_reason is None


def test_missing_wordlist_and_directory(tmp_path):
    with pytest.raises(ConfigError):
        WordlistAuditor(tmp_path / "nope.txt", confirm_ownership=True)
    with pytest.raises(ConfigError):
        WordlistAuditor(tmp_path, confirm_ownership=True)


def test_binary_wordlist_blank_lines_and_empty_list(tmp_path):
    words = [b"", b"\xff\xfeabc", b"", b"\x00\x01"]
    report = auditor(tmp_path, words).audit([pair(md5(b"\xff\xfeabc"))])
    assert report.outcomes[0].cracked and report.outcomes[0].guess_rank == 1
    empty = auditor(tmp_path, [b""]).audit([pair(md5(b"x"))])
    assert empty.candidates_tried == 0 and not empty.outcomes[0].cracked


def test_max_candidates_and_time_cap(tmp_path):
    words = [f"w{n}".encode() for n in range(10)]
    limited = auditor(tmp_path, words, max_candidates=5).audit([pair(md5(b"w8"))])
    assert not limited.outcomes[0].cracked and limited.stopped == "candidate limit reached"
    expired = auditor(tmp_path, words, max_seconds=-1).audit([pair(md5(b"w1"))])
    assert not expired.outcomes[0].cracked and expired.stopped == "time limit reached"


def test_parallel_matches_serial(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_module, "CHUNK_WORDS", 2)
    words = [f"word{n}".encode() for n in range(9)]
    items = [pair(md5(b"word7")), pair(md5(b"word0")), pair(md5(b"absent"))]
    serial = auditor(tmp_path, words).audit(items)
    parallel = auditor(tmp_path, words, workers=2).audit(items)
    assert serial.outcomes == parallel.outcomes
    assert serial.outcomes[0].guess_rank == 8 and not serial.outcomes[2].cracked


def test_duplicate_hashes_both_cracked(tmp_path):
    report = auditor(tmp_path).audit([pair(md5(b"delta")), pair(md5(b"delta"))])
    assert report.outcomes[0].cracked and report.outcomes[1].cracked


def test_bcrypt_skipped_without_module(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_module, "find_spec", lambda name: None)
    report = auditor(tmp_path).audit([pair("$2b$12$" + "a" * 53)])
    assert "bcrypt" in report.outcomes[0].skipped_reason


def test_unsupported_scheme_skipped(tmp_path):
    report = auditor(tmp_path).audit([pair("$6$saltsalt$" + "a" * 86), pair("$1$saltsalt$" + "a" * 22)])
    assert all("not supported" in o.skipped_reason for o in report.outcomes.values())


def test_pbkdf2_with_absurd_iterations_or_bad_base64_skipped(tmp_path):
    huge = pair("pbkdf2_sha256$999999999$saltsalt$" + "YWJj" * 11)
    report = auditor(tmp_path).audit([huge])
    assert "iteration" in report.outcomes[0].skipped_reason


def test_ntlm_via_pwdump_hint(tmp_path):
    # Runs whether or not this OpenSSL has MD4: the audit falls back to the pure-Python digest.
    digest = "8846f7eaee8fb117ad06bdd830b7586c"  # NTLM of "password", as published for Windows
    report = auditor(tmp_path, [b"x", b"password"]).audit([pair(digest, hint="ntlm")])
    assert report.outcomes[0].cracked and report.outcomes[0].guess_rank == 2
    digest = ntlm_hex(b"charlie")
    report = auditor(tmp_path).audit([pair(digest, hint="ntlm")])
    assert report.outcomes[0].guess_rank == 3


def test_hit_is_reduced_to_numbers_and_nist_rules(tmp_path):
    report = auditor(tmp_path, [b"password"]).audit([pair(md5(b"password"))])
    outcome = report.outcomes[0]
    assert outcome.strength.score <= 1 and {"GVA-PW-001", "GVA-PW-002"} <= set(outcome.nist_rules)


def test_plaintext_never_in_outcome_repr_or_dump(tmp_path):
    canary = b"Canary-PW-42!zz"
    report = auditor(tmp_path, [canary]).audit([pair(md5(canary))])
    for text in (repr(report), report.model_dump_json(), str(report.model_dump())):
        assert "Canary" not in text


def test_no_socket_use(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the audit must not touch the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert auditor(tmp_path).audit([pair(md5(b"echo"))]).outcomes[0].cracked


def test_expensive_or_malformed_hashes_are_skipped_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_module, "find_spec", lambda name: object())
    slow = pair("$2b$31$" + "a" * 53)
    broken = pair("$6$rounds=-5$saltsalt$" + "a" * 86)
    report = auditor(tmp_path).audit([slow, broken])
    assert "too slow" in report.outcomes[0].skipped_reason
    assert "malformed" in report.outcomes[1].skipped_reason
    assert report.candidates_tried == 0


def test_pbkdf2_with_implausible_length_skipped(tmp_path):
    short = pair("pbkdf2_sha256$1000$saltsalt$" + base64.b64encode(b"abc").decode())
    assert "length" in auditor(tmp_path).audit([short]).outcomes[0].skipped_reason


def test_wordlist_without_newlines_or_with_huge_lines_is_bounded(tmp_path):
    words = [b"\x00" * 3_000_000, b"bravo"]
    report = auditor(tmp_path, words).audit([pair(md5(b"bravo"))])
    assert report.outcomes[0].cracked and report.outcomes[0].guess_rank == 1
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\xff" * 2_000_000)
    report = WordlistAuditor(blob, confirm_ownership=True).audit([pair(md5(b"x"))])
    assert report.candidates_tried == 0 and not report.outcomes[0].cracked


def test_exhausted_wordlist_is_not_reported_as_a_limit(tmp_path):
    report = auditor(tmp_path, max_candidates=len(WORDS)).audit([pair(md5(b"absent"))])
    assert report.candidates_tried == len(WORDS) and report.stopped is None
