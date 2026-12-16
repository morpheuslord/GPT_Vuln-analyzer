"""Small builders shared by the eval tests."""

from evals.corpora.schema import CorpusKind, EvalFixture
from gva.core.evidence import DeterministicReport, Fact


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
