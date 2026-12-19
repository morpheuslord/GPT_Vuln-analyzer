"""Fuzz every record parser kind with a fuzzed spec and fuzzed bytes.

A spec that fails validation (ValidationError) is the documented refusal. A parser that
raises ToolUnavailable (an optional library is missing) is documented too. Anything else is a crash.
"""

import re
import sys
from typing import get_args

import atheris

with atheris.instrument_imports():
    from pydantic import ValidationError

    from gva.errors import ToolUnavailable
    from gva.ingest.parsers import ParserKind, ParserSpec, RecordParser

KINDS = list(get_args(ParserKind))
DELIMITERS = [",", " ", "\t", "|", ";"]
# Regex parsers take an already checked pattern; the fuzzer varies the data, not the pattern.
PATTERN = r"(?P<src>\S+) (?P<status>\d+)"


def test_one_input(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    kind = fuzzed.PickValueInList(KINDS)
    try:
        spec = ParserSpec(
            kind=kind,
            records_path=fuzzed.ConsumeUnicodeNoSurrogates(40) if fuzzed.ConsumeBool() else None,
            delimiter=fuzzed.PickValueInList(DELIMITERS) if fuzzed.ConsumeBool() else None,
            fields=[fuzzed.ConsumeUnicodeNoSurrogates(16)] if fuzzed.ConsumeBool() else None,
            pattern=PATTERN if kind == "regex" else None,
            bare_records=fuzzed.ConsumeBool(),
        )
    except ValidationError:
        return
    parser = RecordParser.for_spec(spec, re.compile(PATTERN) if kind == "regex" else None)
    try:
        records = list(parser.parse(fuzzed.ConsumeBytes(8192)))
    except ToolUnavailable:
        return
    if [record.index for record in records] != sorted(record.index for record in records):
        raise RuntimeError(f"{kind} yielded records out of order")
    if len(parser.error_notes) > RecordParser.MAX_NOTES:
        raise RuntimeError(f"{kind} kept more error notes than allowed")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
