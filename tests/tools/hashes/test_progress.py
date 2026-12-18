"""Live progress from the hashes tool: counts and file names only, never a hash or a password."""

from __future__ import annotations

import hashlib

from gva.tools.hashes.tool import HashesInput, HashesTool
from tests.tools.progress_recorder import ProgressRecorder, null_ctx


def md5(text: str) -> str:
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def write(tmp_path, name, lines):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


async def collect(**kwargs):
    recorder = ProgressRecorder()
    raw = await HashesTool().collect(HashesInput(**kwargs), recorder.ctx())
    return recorder, raw


async def test_hashes_identified_and_audited_with_totals(tmp_path):
    hashes = write(tmp_path, "h.txt", [md5("summer"), md5("winter"), md5("not-in-list"), "plainly not a hash"])
    words = write(tmp_path, "w.txt", ["alpha", "summer", "beta", "winter"])
    recorder, raw = await collect(hashes_file=hashes, audit_wordlist=words, i_own_these_hashes=True)
    stages = recorder.stages()
    assert stages[:2] == ["hashes: reading h.txt", "hashes: identifying 4 hashes"]
    assert any(s.startswith("hashes: wordlist audit of 3 hashes with w.txt") for s in stages)
    identified = recorder.updates("hashes")
    assert identified[0]["current"] == 0 and identified[0]["total"] == 4
    assert recorder.final("hashes")["current"] == 4
    assert recorder.events_message("hashes") == "3 recognised, 1 unrecognised"
    wordlist = recorder.final("wordlist")
    assert wordlist["current"] == raw.data["audit_tried"] == 4 and wordlist["total"] is None
    assert recorder.events_message("wordlist") == "2 matched"
    shown = recorder.text()
    for secret in ("summer", "winter", md5("summer"), md5("winter")):
        assert secret not in shown


async def test_passwords_counted_per_line(tmp_path):
    passwords = write(tmp_path, "p.txt", ["hunter2", "", "correct horse battery staple"])
    recorder, raw = await collect(passwords_file=passwords)
    assert recorder.stages() == ["hashes: rating passwords in p.txt"]
    final = recorder.final("passwords")
    assert final["current"] == final["total"] == 3 and final["unit"] == "lines"
    assert recorder.events_message("passwords") == "2 rated, 0 over the limit"
    assert len(raw.data["passwords"]) == 2
    assert "hunter2" not in recorder.text() and "horse" not in recorder.text()


async def test_progress_does_not_change_the_observation(tmp_path):
    hashes = write(tmp_path, "h.txt", [md5("summer"), "$2b$08$" + "a" * 53])
    words = write(tmp_path, "w.txt", ["summer"])
    kwargs = dict(hashes_file=hashes, audit_wordlist=words, i_own_these_hashes=True)
    _, loud = await collect(**kwargs)
    quiet = await HashesTool().collect(HashesInput(**kwargs), null_ctx())
    assert loud.data == quiet.data
