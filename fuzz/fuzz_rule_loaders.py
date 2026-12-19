"""Fuzz the rule loaders: any text in any rule format must load or be skipped with a reason.

A loader never raises for bad input, so any exception here is a crash.
"""

import sys

import atheris

with atheris.instrument_imports():
    from gva.rules.loaders.base import LoaderRegistry
    from gva.rules.model import LoadResult, Provenance, RuleFormat

REGISTRY = LoaderRegistry()
FORMATS = list(RuleFormat)


def test_one_input(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    fmt = fuzzed.PickValueInList(FORMATS)
    text = fuzzed.ConsumeUnicodeNoSurrogates(8192)
    provenance = Provenance(source_id="fuzz", source_name="Fuzz", license="MIT", credit="fuzz", format=fmt)
    result = REGISTRY.for_format(fmt).parse(text, "fuzz.rule", provenance)
    if not isinstance(result, LoadResult):
        raise TypeError(f"{fmt} loader returned {type(result).__name__}, not LoadResult")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
