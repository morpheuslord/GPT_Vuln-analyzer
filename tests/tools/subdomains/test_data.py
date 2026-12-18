import json
import time
from importlib import resources

import pytest
from pydantic import ValidationError

from gva.tools.subdomains.takeover import Fingerprint, FingerprintTable


def test_bundled_table_loads_and_every_entry_cites_a_source():
    table = FingerprintTable.load()
    assert len(table.entries) >= 20
    assert all(e.source_url.startswith("https://") for e in table.entries)
    assert {e.verdict for e in table.entries} == {"vulnerable", "edge_case", "not_vulnerable"}


def test_table_matches_by_label_boundary():
    table = FingerprintTable.load()
    assert [f.service for f in table.find("my-bucket.s3.amazonaws.com.")] == ["AWS S3"]
    assert table.find("notgithub.io") == []  # "github.io" must not match "notgithub.io"
    assert table.find("user.GitHub.io")[0].service == "GitHub Pages"
    assert table.find("example.org") == []
    assert table.find("") == []


@pytest.mark.parametrize(
    "entry",
    [
        {"service": "x", "cnames": [], "verdict": "vulnerable", "source_url": "u", "http_body": "b"},
        {"service": "x", "cnames": ["a.b"], "verdict": "vulnerable", "source_url": "u"},
        {"service": "x", "cnames": ["a.b"], "verdict": "maybe", "source_url": "u", "http_body": "b"},
        {"service": "", "cnames": ["a.b"], "verdict": "vulnerable", "source_url": "u", "http_body": "b"},
        {
            "service": "x",
            "cnames": ["a.b"],
            "verdict": "vulnerable",
            "source_url": "u",
            "http_body": "b",
            "http_status": 999,
        },
        {"service": "x", "cnames": ["a.b"], "verdict": "vulnerable", "source_url": "u", "http_body": "b", "extra": 1},
    ],
)
def test_bad_entries_rejected(entry):
    with pytest.raises(ValidationError):
        Fingerprint.model_validate(entry)


def test_bad_file_rejected(tmp_path):
    bad = tmp_path / "t.json"
    bad.write_text(json.dumps({"source": "s", "entries": [{"service": "x"}]}))
    with pytest.raises(ValidationError):
        FingerprintTable.load(bad)
    bad.write_text("{not json")
    with pytest.raises(ValueError):
        FingerprintTable.load(bad)


def test_response_matching_is_literal_and_case_insensitive():
    fp = FingerprintTable.load().find("x.s3.amazonaws.com")[0]
    assert fp.matches_response(404, "<Error>THE SPECIFIED BUCKET DOES NOT EXIST</Error>")
    assert not fp.matches_response(200, "welcome")
    assert not fp.matches_response(None, "")


def test_matching_big_hostile_body_is_fast():
    fp = FingerprintTable.load().entries[0]
    start = time.perf_counter()
    fp.matches_response(200, "a" * 65536)
    assert time.perf_counter() - start < 1


def test_wordlist_is_clean_and_has_the_classics():
    text = resources.files("gva.data").joinpath("wordlists/subdomains.txt").read_text("utf-8")
    words = text.split("\n")[:-1] if text.endswith("\n") else text.split("\n")
    assert len(words) == len(set(words)) and all(w == w.strip().lower() and w for w in words)
    assert {"www", "mail", "ftp"} <= set(words)
    assert all(all(c.isalnum() or c in "-." for c in w) for w in words)
