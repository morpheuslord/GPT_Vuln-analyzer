"""Small builders shared by the eval tests."""

import pytest

from evals.corpora.schema import CorpusKind, EvalFixture
from gva.core.evidence import DeterministicReport, Fact


def pipeline_ready() -> bool:
    """True once the quarantine, agent factory and hybrid pipeline are real, not placeholders.

    The harness drives GVA's real pipeline, which lands in separate foundation tasks; until
    all three are merged the pipeline-driven tests skip instead of failing on a placeholder.
    """
    from gva.intel.lookup import NullIntel
    from gva.intel.standards import Standards
    from gva.llm.agents import AgentFactory
    from gva.llm.providers import ProviderRegistry
    from gva.settings import Settings

    try:
        from gva.core.pipeline import HybridPipeline

        settings = Settings()
        factory = AgentFactory(ProviderRegistry(settings), settings)
        HybridPipeline(factory, settings, Standards.load(), NullIntel()).quarantine()
    except NotImplementedError:
        return False
    return hasattr(factory, "prompt")


needs_pipeline = pytest.mark.skipif(not pipeline_ready(), reason="needs the real quarantine, agents and pipeline")


def make_fixture(fixture_id: str = "clean/t/a/vulnerable", tool: str = "t", **over) -> EvalFixture:
    report = DeterministicReport(
        tool=tool,
        subject="h",
        facts=[Fact(fact_id="f1", kind="k", subject="h", value="v", source="s")],
        findings=[],
    )
    data = {"fixture_id": fixture_id, "corpus": CorpusKind.CLEAN, "tool": tool, "subject": "h", "report": report}
    data.update(over)
    return EvalFixture(**data)
