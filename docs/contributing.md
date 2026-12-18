# Contributing

Thanks for helping. This page covers the development setup and the rules the code follows. The short
version of the process is in
[CONTRIBUTING.md](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/CONTRIBUTING.md).

## Set up

```bash
git clone https://github.com/morpheuslord/GPT_Vuln-analyzer
cd GPT_Vuln-analyzer
uv sync --all-extras --group dev
uv run pytest
```

## Checks that must pass

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
uv run mkdocs build --strict      # when you touch docs
```

Mypy runs in strict mode on `gva.core`, `gva.llm` and `gva.scope`.

The end-to-end tests in `tests/e2e/` drive the real `gva` command against local targets; run them
alone with `uv run pytest -m e2e tests/e2e`. See [End-to-end tests](development/e2e.md).

## Pull requests run only affected tests

CI runs the tests mapped to the files you changed. `tests/affected.toml` maps source globs to test folders.
When you add a source directory, add a `[[map]]` entry in the same commit. Changes to shared code
(`src/gva/core/**`, `src/gva/llm/**`, `src/gva/scope.py`, `src/gva/settings.py`, `src/gva/errors.py`,
`pyproject.toml`, `uv.lock`, `tests/conftest.py`, `tests/fakes/**`) and any unmapped source file select the
whole suite. The full suite always runs on `main`, release tags and nightly. Locally:

```bash
uv run pytest --changed-since origin/main
```

## Code rules

- Object-oriented, with sensible abstraction. Extend an existing class before adding a new one, and avoid helper sprawl.
- Plain, human comments and docstrings.
- Tools never call a model. They implement the deterministic stage and the evidence pack; the pipeline does the rest.
- The model never mints identifiers, counts, scores, hosts or locations, and never sees secrets.
- Nothing exploits. Every contact with a target goes through the scope guard.

## Tests

Every public entry point is tested across good, bad, expected-error, unexpected, absurd and hostile inputs, offline. Use recorded
fixtures, `respx`, `moto`, and Pydantic AI's `TestModel` or `FunctionModel`. Mark anything that needs the network with `@pytest.mark.network`.

## Adding a tool

1. Subclass `Tool` and declare its `ToolSpec`: name, description, input model, safety tier and supported LLM roles.
2. Implement `collect`, `analyse` and `evidence_pack`. Add `llm_tools()` only for read-only lookups.
3. Register it under the `gva.tools` entry-point group in `pyproject.toml`.
4. Add fixtures, tests, a `[[map]]` entry and a docs page under `docs/tools/`, and add the page to `mkdocs.yml`.

## Commits and releases

Commits are single-author. Releases are cut from tags: `v3.0.0a1` publishes to TestPyPI and an `edge` image,
`v3.0.0` publishes to PyPI and `latest`. Add your change to `CHANGELOG.md` under **Unreleased**.

The maintainer configures PyPI and TestPyPI trusted publishers once, for the `pypi` and `testpypi` GitHub environments of the
`release.yml` workflow.
