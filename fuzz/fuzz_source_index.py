"""Fuzz the source index parser: a document either parses into https-only sources or raises ConfigError.

Random text rarely becomes valid TOML, so half the runs build a document around fuzzed
repository URLs, ids and folder paths.
"""

import sys
from urllib.parse import urlparse

import atheris

with atheris.instrument_imports():
    from gva.errors import ConfigError
    from gva.rules.sources import SourceIndex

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


def TestOneInput(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    text = build_document(fuzzed) if fuzzed.ConsumeBool() else fuzzed.ConsumeUnicodeNoSurrogates(8192)
    try:
        index = SourceIndex.parse(text, "fuzz-sources.toml")
    except ConfigError:
        return
    for entry in index.sources:
        # Every repository a parsed index accepts must be fetched over https, whatever the casing.
        if urlparse(entry.repo).scheme != "https":
            raise RuntimeError(f"index accepted a non-https repository: {entry.repo!r}")


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
