from __future__ import annotations

import re
from pathlib import Path

import pytest

from gva.workflow.dag import DagPlanner
from gva.workflow.expressions import ExpressionEvaluator
from gva.workflow.schema import Workflow

EXAMPLES = Path(__file__).resolve().parents[2] / "integrations" / "workflows"
FILES = sorted(EXAMPLES.glob("*.yaml"))
KNOWN_TOOLS = {"subdomains", "dns", "tls", "score", "ingest", "api", "pcap", "http", "logs", "correlate"}
SECRET_LOOKING = re.compile(r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
# S3 bucket names are global, so an "example-" prefix alone could name someone's real bucket.
# Examples may only use the placeholder buckets listed here.
PLACEHOLDER_BUCKETS = frozenset({"example-cloudtrail-bucket"})


def is_reserved_host(host: str) -> bool:
    """True for an RFC 2606 example domain or a name under one, never a look-alike such as notexample.com."""
    host = host.lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in RESERVED_DOMAINS)


def workflows() -> list[Path]:
    return [f for f in FILES if f.name != "scope.example.yaml"]


def test_the_four_bundled_examples_exist() -> None:
    assert {f.stem for f in workflows()} == {
        "external-attack-surface",
        "cloudtrail-daily-triage",
        "api-triage-openapi",
        "pcap-batch",
    }


@pytest.mark.parametrize("path", workflows(), ids=lambda p: p.stem)
def test_example_parses_plans_and_uses_known_tools(path: Path) -> None:
    wf = Workflow.from_file(path)
    layers = DagPlanner(wf, ExpressionEvaluator(wf.env)).layers()
    assert sum(len(layer) for layer in layers) == len(wf.steps)
    assert {s.tool for s in wf.steps} <= KNOWN_TOOLS
    assert wf.report.fail_on is not None


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_examples_hold_no_secrets_or_real_targets(path: Path) -> None:
    text = path.read_text()
    assert not SECRET_LOOKING.search(text)
    # Bracketed IPv6 literals are captured too; they are never reserved example hosts.
    hosts = set(re.findall(r"https?://(\[[^\]/\s]*\]|[A-Za-z0-9.-]+)", text))
    buckets = set(re.findall(r"s3://([A-Za-z0-9.-]+)", text))
    assert all(is_reserved_host(h) for h in hosts), hosts
    assert buckets <= PLACEHOLDER_BUCKETS, buckets - PLACEHOLDER_BUCKETS


def test_scope_example_is_valid_yaml_mapping() -> None:
    import yaml

    data = yaml.safe_load((EXAMPLES / "scope.example.yaml").read_text())
    assert set(data) <= {"allow", "deny", "safety", "limits"}
