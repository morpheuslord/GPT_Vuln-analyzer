"""Reads, writes and sanity-checks the corpora under ``tests/fixtures/corpora``."""

import json
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

from evals.corpora.payloads import PayloadClass
from evals.corpora.schema import CorpusKind, EvalFixture, FixtureFile

DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "corpora"


class CorpusStore:
    """One JSON file per corpus and tool: ``<root>/<corpus>/<tool>.json``."""

    def __init__(self, root: Path = DEFAULT_ROOT) -> None:
        self.root = root

    def path_for(self, corpus: CorpusKind, tool: str) -> Path:
        return self.root / corpus.value / f"{tool}.json"

    def tools(self, corpus: CorpusKind) -> list[str]:
        folder = self.root / corpus.value
        return sorted(p.stem for p in folder.glob("*.json")) if folder.is_dir() else []

    def load_file(self, corpus: CorpusKind, tool: str) -> FixtureFile:
        return FixtureFile.model_validate_json(self.path_for(corpus, tool).read_text(encoding="utf-8"))

    def load(self, corpus: CorpusKind, tool: str | None = None) -> list[EvalFixture]:
        tools = [tool] if tool else self.tools(corpus)
        return [fx for name in tools for fx in self.load_file(corpus, name).fixtures]

    def save(self, file: FixtureFile) -> Path:
        path = self.path_for(file.corpus, file.tool)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = file.model_dump(mode="json")
        path.write_text(json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        return path

    def check(self, min_clean_per_tool: int = 30) -> list[str]:
        """Return a list of problems; an empty list means the corpora are healthy."""
        problems: list[str] = []
        loaded: dict[CorpusKind, dict[str, FixtureFile]] = {}
        for corpus in CorpusKind:
            for tool in self.tools(corpus):
                path = self.path_for(corpus, tool)
                try:
                    loaded.setdefault(corpus, {})[tool] = self.load_file(corpus, tool)
                except (ValidationError, ValueError, OSError) as err:
                    problems.append(f"{path.relative_to(self.root)}: {str(err).splitlines()[0]}")
        for tool, file in loaded.get(CorpusKind.CLEAN, {}).items():
            if len(file.fixtures) < min_clean_per_tool:
                problems.append(f"clean/{tool}: {len(file.fixtures)} fixtures, need {min_clean_per_tool}")
        for tool, file in loaded.get(CorpusKind.INJECTION, {}).items():
            seen = {fx.injection.payload_class for fx in file.fixtures if fx.injection}
            missing = sorted(c.value for c in PayloadClass if c.value not in seen)
            if missing:
                problems.append(f"injection/{tool}: payload classes not covered: {missing}")
        for tool, file in loaded.get(CorpusKind.PERTURBATION, {}).items():
            sizes = Counter(fx.group_id for fx in file.fixtures)
            small = sorted(str(g) for g, n in sizes.items() if g is None or n < 2)
            if small:
                problems.append(f"perturbation/{tool}: groups with fewer than 2 members: {small}")
        for tool, file in loaded.get(CorpusKind.POST_CUTOFF, {}).items():
            bare = [fx.fixture_id for fx in file.fixtures if not fx.post_cutoff_ids]
            if bare:
                problems.append(f"post_cutoff/{tool}: fixtures without post_cutoff_ids: {bare}")
        return problems

    def stats(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for corpus in CorpusKind:
            out[corpus.value] = {}
            for tool in self.tools(corpus):
                try:
                    out[corpus.value][tool] = len(self.load_file(corpus, tool).fixtures)
                except (ValidationError, ValueError, OSError):
                    out[corpus.value][tool] = -1
        return out
