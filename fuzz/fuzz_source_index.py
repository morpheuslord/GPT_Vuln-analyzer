"""Fuzz the source index parser: a document either parses into https-only sources or raises ConfigError.

Random text rarely becomes valid TOML, so half the runs build a document around fuzzed
repository URLs, ids and folder paths.
"""

import sys

import atheris

with atheris.instrument_imports():
    from gva.errors import ConfigError
    from gva.rules.sources import COMMIT_SHA, SourceIndex

REPOS = [
    "https://github.com/owner/repo",
    "HTTP://github.com/owner/repo",
    "http://github.com/owner/repo",
    "HtTpS://github.com/owner/repo",
    "https://evil.example/owner/repo",
    "ftp://github.com/owner/repo",
    "https://github.com/owner/repo\nx",
    "https://github.com/../../repo",
    "",
]
DOCUMENT = """version = 1

[[sources]]
id = "{source_id}"
name = "Fuzz"
repo = "{repo}"
ref = "{ref}"
license = "{license}"
license_url = "https://opensource.org/license/mit"
credit = "Fuzz"
homepage = "https://example.com"
enabled_by_default = false

[[sources.folders]]
path = "{path}"
format = "sigma"
"""


def build_document(fuzzed: atheris.FuzzedDataProvider) -> str:
    """A document with fuzzed values in the fields most likely to be checked."""
    return DOCUMENT.format(
        source_id=fuzzed.ConsumeUnicodeNoSurrogates(40),
        repo=fuzzed.PickValueInList(REPOS),
        ref=fuzzed.ConsumeUnicodeNoSurrogates(60),
        license=fuzzed.ConsumeUnicodeNoSurrogates(20),
        path=fuzzed.ConsumeUnicodeNoSurrogates(80),
    )


def test_one_input(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    text = build_document(fuzzed) if fuzzed.ConsumeBool() else fuzzed.ConsumeUnicodeNoSurrogates(8192)
    try:
        index = SourceIndex.parse(text, "fuzz-sources.toml")
    except ConfigError:
        return
    for entry in index.sources:
        # What a parsed index accepts must be fetched over https from GitHub, at a pinned commit, from plain folders.
        if not entry.repo.startswith("https://github.com/"):
            raise RuntimeError(f"index accepted a repository off GitHub or off https: {entry.repo!r}")
        if not COMMIT_SHA.fullmatch(entry.ref):
            raise RuntimeError(f"index accepted a ref that is not a commit: {entry.ref!r}")
        for folder in entry.folders:
            if ".." in folder.path.split("/") or folder.path.startswith("/") or "\\" in folder.path:
                raise RuntimeError(f"index accepted a folder path that can climb out: {folder.path!r}")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
