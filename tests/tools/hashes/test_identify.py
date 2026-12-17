import hashlib

import pytest

from gva.core.evidence import Severity
from gva.tools.hashes.identify import HashEntry, HashFileReader, HashIdentifier
from gva.tools.hashes.profiles import SchemeCatalog

C64 = "a" * 86
SAMPLES = {
    "bcrypt": "$2b$12$" + "a" * 53,
    "argon2id": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
    "yescrypt": "$y$j9T$saltsalt$" + "a" * 43,
    "scrypt": "$scrypt$ln=16,r=8,p=1$c29tZXNhbHQ$" + "a" * 43,
    "sha512crypt": "$6$saltsalt$" + C64,
    "sha256crypt": "$5$saltsalt$" + "a" * 43,
    "md5crypt": "$1$saltsalt$" + "a" * 22,
    "apr1": "$apr1$saltsalt$" + "a" * 22,
    "phpass": "$P$B" + "a" * 30,
    "pbkdf2-sha256": "$pbkdf2-sha256$29000$N2YMwXgrvbc5XSMOQ0qOUQ$" + "a" * 43,
    "mysql5": "*" + "A" * 40,
    "descrypt": "abJnggxhB/yWI",
    "md5": hashlib.md5(b"canary").hexdigest(),  # noqa: S324 - test data
    "sha1": hashlib.sha1(b"canary").hexdigest(),  # noqa: S324
    "sha256": hashlib.sha256(b"canary").hexdigest(),
    "sha512": hashlib.sha512(b"canary").hexdigest(),
}


def identify(raw: str):
    return HashIdentifier().identify(HashEntry(line_no=1, raw=raw))


@pytest.mark.parametrize(("scheme", "raw"), SAMPLES.items())
def test_each_scheme_family_identified(scheme, raw):
    assert identify(raw)[0].scheme == scheme


def test_parameters_parsed():
    assert identify(SAMPLES["bcrypt"])[0].params == {"cost": 12}
    assert identify(SAMPLES["argon2id"])[0].params == {"m": 65536, "t": 3, "p": 4}
    assert identify(SAMPLES["scrypt"])[0].params == {"ln": 16, "r": 8, "p": 1}
    assert identify(SAMPLES["sha512crypt"])[0].params == {"rounds": 5000}
    assert identify("$6$rounds=656000$saltsalt$" + C64)[0].params == {"rounds": 656000}
    assert identify(SAMPLES["phpass"])[0].params == {"log2_rounds": 13}
    assert identify(SAMPLES["pbkdf2-sha256"])[0].params == {"iterations": 29000}
    django = "pbkdf2_sha256$600000$saltsalt$" + "YWJj" * 11
    assert identify(django)[0].scheme == "pbkdf2-sha256"


def test_ambiguous_32_hex_lists_md5_and_ntlm():
    schemes = [c.scheme for c in identify(SAMPLES["md5"])]
    assert schemes[:2] == ["md5", "ntlm"] and "lm" in schemes


def test_ldap_and_django_wrappers():
    assert identify("{SSHA}" + "a" * 40)[0].scheme == "ldap-sha1"
    assert identify("{SSHA}" + "a" * 40)[0].salted is True
    assert identify("{CRYPT}" + SAMPLES["bcrypt"])[0].scheme == "bcrypt"
    assert identify("md5$salt$" + "a" * 32)[0].scheme == "django-md5"


@pytest.mark.parametrize(
    "raw",
    [
        "", "$", "$6$", "$6$salt$", "\x00\x00", "x" * 1_000_000, "пароль", "$2b$12$short", "{}", "{UNKNOWN}abc",
        "$argon2id$v=19$m=99999999999999999999,t=1,p=1$c2FsdA$aGFzaA", "$pbkdf2-sha256$abc$salt$hash",
        "$6$rounds=-5$salt$" + C64, "💥" * 40, "g" * 32,
    ],
)  # fmt: skip
def test_garbage_inputs_never_crash(raw):
    for candidate in identify(raw):
        assert 0 <= candidate.confidence <= 1


def test_absurd_costs_flagged_invalid_not_allocated():
    assert identify("$2b$99$" + "a" * 53)[0].params_invalid
    huge = identify("$argon2id$v=19$m=99999999999,t=1,p=1$c2FsdA$aGFzaA")[0]
    assert huge.params_invalid
    assert identify("$6$rounds=99999999999999999999$s$" + C64)[0].params_invalid


def test_reader_formats_and_locked_accounts():
    text = "\n".join(
        [
            "# comment",
            "",
            "root:" + SAMPLES["sha512crypt"] + ":19000:0:99999:7:::",
            "daemon:*:19000:0:99999:7:::",
            "locked:!" + SAMPLES["sha512crypt"] + ":19000::::::",
            "nopass:!!:19000::::::",
            "bob:1001:" + "a" * 32 + ":" + "b" * 32 + ":::",
            "c" * 32 + ":somesalt",
            SAMPLES["bcrypt"],
            "carol:*" + "A" * 40,
        ]
    )
    result = HashFileReader().read(text)
    assert result.locked == 3
    assert [e.line_no for e in result.entries] == [3, 7, 7, 8, 9, 10]
    assert result.entries[1].hint == "ntlm" and result.entries[2].hint == "lm"
    assert result.entries[3].salt == "somesalt"
    assert identify_entry(result.entries[5]) == "mysql5"


def identify_entry(entry):
    return HashIdentifier().identify(entry)[0].scheme


def test_reader_oversized_and_binary():
    result = HashFileReader().read("x" * 5000 + "\n\x00\x00\n" + SAMPLES["md5"])
    assert result.oversized == 1 and len(result.entries) == 1
    assert HashFileReader().read("").entries == []
    assert HashFileReader().read("   \n\t\n").entries == []


def test_raw_not_in_repr_or_dump():
    entry = HashEntry(line_no=1, raw="SECRETHASHVALUE", salt="SECRETSALT")
    for text in (repr(entry), entry.model_dump_json(), str(entry.model_dump())):
        assert "SECRET" not in text


def assess(raw: str):
    return {a.rule_id for a in SchemeCatalog().assess(identify(raw)[0])}


def test_scheme_weakness_rules():
    assert assess(SAMPLES["md5"]) >= {"GVA-HASH-001", "GVA-HASH-002"}
    assert "GVA-HASH-004" in assess(SAMPLES["md5crypt"])
    assert assess(SAMPLES["argon2id"]) == set()
    assert assess("{SSHA}" + "a" * 40) == {"GVA-HASH-001", "GVA-HASH-005"}
    assert "GVA-HASH-005" in assess(SAMPLES["md5crypt"])
    assert "GVA-HASH-005" not in assess(SAMPLES["bcrypt"])
    lm = SchemeCatalog().assess(HashIdentifier().identify(HashEntry(line_no=1, raw="a" * 32, hint="lm"))[0])
    assert max(a.severity for a in lm) == Severity.CRITICAL


def test_cost_threshold_boundaries():
    assert "GVA-HASH-003" in assess("$2b$09$" + "a" * 53)
    assert "GVA-HASH-003" not in assess("$2b$10$" + "a" * 53)
    assert "GVA-HASH-003" in assess("$pbkdf2-sha256$599999$c2FsdA$" + "a" * 43)
    assert "GVA-HASH-003" not in assess("$pbkdf2-sha256$600000$c2FsdA$" + "a" * 43)
    assert "GVA-HASH-003" not in assess("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
    assert "GVA-HASH-003" in assess("$argon2id$v=19$m=19455,t=2,p=1$c2FsdA$aGFzaA")
    assert "GVA-HASH-003" not in assess("$argon2id$v=19$m=65536,t=1,p=1$c2FsdA$aGFzaA")
    assert "GVA-HASH-003" in assess("$scrypt$ln=14,r=8,p=1$c2FsdA$" + "a" * 43)
    assert "GVA-HASH-003" not in assess("$scrypt$ln=17,r=8,p=1$c2FsdA$" + "a" * 43)
    assert "GVA-HASH-003" in assess("$6$rounds=5000$saltsalt$" + C64)


def test_invalid_params_give_malformed_rule_only():
    assert assess("$2b$99$" + "a" * 53) == {"GVA-HASH-006"}


def test_nested_crypt_wrappers_do_not_recurse():
    assert identify("{CRYPT}" * 600 + SAMPLES["md5crypt"]) == []
    assert identify("{crypt}" + SAMPLES["md5crypt"])[0].scheme == "md5crypt"


def test_negative_or_junk_rounds_are_invalid_not_defaulted():
    for rounds in ("-5", "abc", "", "\u00b2", "\u0661\u0662"):
        candidate = identify(f"$6$rounds={rounds}$saltsalt$" + C64)[0]
        assert candidate.scheme == "sha512crypt" and candidate.params_invalid and candidate.params == {}


def test_non_ascii_digits_are_not_costs():
    assert identify("$2b$\u0661\u0662$" + "a" * 53) == []


def test_django_without_salt_is_unsalted():
    assert identify("sha1$$" + "a" * 40)[0].salted is False
    assert identify("sha1$abc$" + "a" * 40)[0].salted is True


def test_reader_caps_entries(monkeypatch):
    from gva.tools.hashes import identify as identify_module

    monkeypatch.setattr(identify_module, "MAX_ENTRIES", 3)
    result = HashFileReader().read("\n".join(SAMPLES["md5"] for _ in range(10)))
    assert len(result.entries) == 3 and result.over_limit == 7
