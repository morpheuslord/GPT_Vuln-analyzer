"""Fuzz format detection: any head of any object gets a Detection with a sane confidence, never a crash.

Detection parses the head with every built-in format, so this also exercises the parsers on
arbitrary input. A parser that raises ToolUnavailable (an optional library is missing) is documented.
"""

import sys

import atheris

with atheris.instrument_imports():
    from gva.errors import ToolUnavailable
    from gva.ingest.fingerprints import FormatRegistry, Sample

REGISTRY = FormatRegistry.default()
NAMES = set(REGISTRY.names())


def test_one_input(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    sample = Sample(
        key=fuzzed.ConsumeUnicodeNoSurrogates(120),
        head=fuzzed.ConsumeUnicodeNoSurrogates(8192),
        binary_magic=fuzzed.ConsumeBytes(16),
    )
    try:
        detection = REGISTRY.detect(sample)
    except ToolUnavailable:
        return
    if not 0.0 <= detection.confidence <= 1.0:
        raise RuntimeError(f"confidence out of range: {detection.confidence}")
    if detection.spec is not None and detection.spec.name not in NAMES:
        raise RuntimeError(f"detected a format that is not registered: {detection.spec.name!r}")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
