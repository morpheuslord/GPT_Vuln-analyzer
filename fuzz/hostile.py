"""Hostile inputs and checks shared by the fuzz harnesses and the property tests.

Plain standard library only, so a harness can import it without installing anything and
``tests/rules/test_properties.py`` can load it by path. Keep it that way.
"""

from __future__ import annotations

import gzip
import io
import tarfile

# Values that try to break out of a SQL literal or hide one: quote doubling, a statement break,
# NUL, a LIKE wildcard run, a very long value and a deeply nested regex.
HOSTILE_VALUES = ["'; DROP TABLE events; --", "a'b", "\x00", "%_\\", "'" * 3, "x" * 5000, "(" * 200]

# Archive member names (without the GitHub prefix) that try to leave the destination or hide.
HOSTILE_NAMES = [
    "rules/ok.yml",
    "../escape.yml",
    "rules/../../escape.yml",
    "/escape.yml",
    "rules\\escape.yml",
    "rules/\x9b2J.yml",
    "rules/\x7f.yml",
    "rules/" + "a" * 300 + ".yml",
    "other/skipped.yml",
    "rules/",
]

PREFIX = "repo-abc"
KINDS = ["file", "dir", "symlink", "hardlink", "chardev", "fifo"]
_TYPES = {
    "file": tarfile.REGTYPE,
    "dir": tarfile.DIRTYPE,
    "symlink": tarfile.SYMTYPE,
    "hardlink": tarfile.LNKTYPE,
    "chardev": tarfile.CHRTYPE,
    "fifo": tarfile.FIFOTYPE,
}


def has_stray_semicolon(sql: str) -> bool:
    """True when a ``;`` sits outside a quoted literal or identifier, or a quote is left open."""
    quote = ""
    index = 0
    while index < len(sql):
        char = sql[index]
        if quote:
            if char == quote:
                if sql[index + 1 : index + 2] == quote:  # a doubled quote is an escaped quote
                    index += 2
                    continue
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == ";":
            return True
        index += 1
    return quote != ""


def tar_gz(members: list[tuple[str, str, bytes]], declared_size: int | None = None) -> bytes:
    """A gzip tar of ``(name, kind, body)`` members, names used as given (no prefix added).

    ``kind`` is one of ``KINDS``. Links point at ``/etc/passwd``. With ``declared_size`` the first
    member's header claims that many bytes while only its real body follows, so the stream is cut short.
    """
    if declared_size is not None and members:
        name, _, body = members[0]
        lying = tarfile.TarInfo(name)
        lying.size = declared_size
        return gzip.compress(lying.tobuf(tarfile.PAX_FORMAT) + body)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, body in members:
            info = tarfile.TarInfo(name)
            info.type = _TYPES[kind]
            info.mode = 0o644
            if kind in ("symlink", "hardlink"):
                info.linkname = "/etc/passwd"
            if kind == "file":
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
            else:
                tar.addfile(info)
    return gzip.compress(buffer.getvalue())
