"""Fuzz the rule compiler with hostile detection values.

Compiled SQL must bind on DuckDB and keep every value inside its quoted literal. A rule the
compiler will not handle raises RuleSkipped, which is the documented outcome and not a crash.
"""

import shutil
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    import duckdb

    from gva.core.evidence import Severity
    from gva.ingest.store import EventStore
    from gva.rules.compiler import RuleCompiler
    from gva.rules.fields import FieldCatalog
    from gva.rules.model import LogSource, Provenance, RuleFormat, RuleSkipped, RuleSpec

WORK = Path(tempfile.mkdtemp(prefix="gva-fuzz-compiler-"))
COMPILER = RuleCompiler(FieldCatalog.load())
# Virtual fields and UDFs must exist for the SQL to bind, so prepare the read-only connection the engine uses.
STORE = EventStore(WORK / "events.duckdb")
STORE.close()
READER = EventStore(WORK / "events.duckdb", read_only=True)
COMPILER.prepare(READER)
PROVENANCE = Provenance(
    source_id="fuzz", source_name="Fuzz", license="MIT", credit="fuzz", format=RuleFormat.NATIVE
)
FIELDS = ["src", "dst", "dport", "action", "path", "ua", "host", "method", "user", "message", "query"]
MODIFIERS = ["", "|contains", "|startswith", "|endswith", "|re", "|all"]
LOGSOURCES = [
    LogSource(product="gva", category="network"),
    LogSource(product="gva", category="web"),
    LogSource(product="gva", category="auth"),
    LogSource(product="gva", category="dns"),
    LogSource(product="gva", category="app"),
]
# Values that try to break out of a literal or hide one: quote doubling, a statement break, NUL and a long regex.
HOSTILE = ["'; DROP TABLE events; --", "a'b", "\x00", "%_\\", "'" * 3, "x" * 5000, "(" * 200]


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


def TestOneInput(data: bytes) -> None:
    fuzzed = atheris.FuzzedDataProvider(data)
    if fuzzed.ConsumeBool():
        field = fuzzed.PickValueInList(FIELDS)
    else:
        field = fuzzed.ConsumeUnicodeNoSurrogates(40)  # usually unmapped, which must be a skip
    value = fuzzed.PickValueInList(HOSTILE) if fuzzed.ConsumeBool() else fuzzed.ConsumeUnicodeNoSurrogates(300)
    spec = RuleSpec(
        id="fuzz:rule",
        local_id="rule",
        title="Fuzz",
        level=Severity.MEDIUM,
        logsource=fuzzed.PickValueInList(LOGSOURCES),
        detection={"selection": {field + fuzzed.PickValueInList(MODIFIERS): value}, "condition": "selection"},
        provenance=PROVENANCE,
    )
    try:
        compiled = COMPILER.compile(spec)
    except RuleSkipped:
        return
    if has_stray_semicolon(compiled.sql):
        raise RuntimeError(f"compiled SQL has a stray ';' or an open quote: {compiled.sql[:300]!r}")
    try:
        READER._conn.execute("EXPLAIN " + compiled.sql)
    except duckdb.Error as exc:
        raise RuntimeError(f"compiled SQL does not bind on DuckDB: {exc}") from exc


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    try:
        atheris.Fuzz()
    finally:
        READER.close()
        shutil.rmtree(WORK, ignore_errors=True)
