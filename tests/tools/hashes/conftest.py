import pytest

from gva.core.evidence import EvidencePack


class PassthroughQuarantine:
    """Stands in for the real Quarantine so tests can see exactly what would reach a model."""

    def build(self, report, untrusted, instructions):
        pack = EvidencePack(
            tool=report.tool,
            subject=report.subject,
            facts=list(report.facts),
            spans=dict(untrusted),
            pseudonyms={},
            instructions=instructions,
        )
        return pack, []


@pytest.fixture
def quarantine():
    return PassthroughQuarantine()
