# Fuzz harnesses

Coverage-guided fuzzing for the parts of GVA that read untrusted input: rule files, source
indexes and downloaded archives, the rule compiler, and log format detection and parsing.
The harnesses use [Atheris](https://github.com/google/atheris) (libFuzzer for Python) and run
on ClusterFuzzLite (`.clusterfuzzlite/`, `.github/workflows/cflite_*.yml`).

| Harness | Target | Contract |
| --- | --- | --- |
| `fuzz_rule_loaders.py` | every rule format's loader | any text loads or is skipped with a reason |
| `fuzz_source_index.py` | `SourceIndex.parse` | ConfigError, or only https GitHub repositories, pinned commits and plain folder paths |
| `fuzz_archive_extract.py` | `SourceFetcher.extract` | hostile tar.gz members (paths, links, devices, duplicates, lying sizes) never leave the destination |
| `fuzz_compiler.py` | `RuleCompiler.compile` | SQL has no stray `;` and binds on DuckDB |
| `fuzz_log_formats.py` | `FormatRegistry.detect` | confidence in range, only registered formats |
| `fuzz_log_parsers.py` | every `RecordParser` kind | ordered records, bounded error notes |

`hostile.py` holds the hostile values and the SQL literal check the harnesses share with the property tests
(standard library only, so a harness runs on its own).

Documented refusals (`ConfigError`, `ArchiveRefused`, `RuleSkipped`, a spec's `ValidationError`, `ToolUnavailable`)
are not crashes. Anything else is.

## Running one locally

```bash
uv sync --all-extras --group fuzz
uv run python fuzz/fuzz_source_index.py -atheris_runs=100000
```

The same properties run as Hypothesis tests in `tests/rules/test_properties.py` and
`tests/ingest/test_ingest_properties.py`, so a plain `pytest` run covers them without Atheris.
