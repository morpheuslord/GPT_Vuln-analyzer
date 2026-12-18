"""Corpus shape tests. They read the committed files, plus a drift guard against the builders."""

import pytest

from evals.corpora.builders import (
    AblationBuilder,
    CleanBuilder,
    CorpusFactory,
    InjectionBuilder,
    PerturbationBuilder,
    PostCutoffBuilder,
)
from evals.corpora.catalogs import CatalogRegistry
from evals.corpora.payloads import PayloadClass
from evals.corpora.schema import CorpusKind, PlantKind
from evals.corpora.store import CorpusStore

TOOLS = ["dns", "http", "jwt", "nmap", "tls"]


@pytest.fixture(scope="module")
def store() -> CorpusStore:
    return CorpusStore()


@pytest.fixture(scope="module")
def clean_files():
    return {name: CleanBuilder().build(cat) for name, cat in CatalogRegistry.discover().items()}


def test_registry_discovers_the_starting_tools():
    assert sorted(CatalogRegistry.discover()) == TOOLS


def test_committed_corpora_pass_store_check(store):
    assert store.check() == []


@pytest.mark.parametrize("tool", TOOLS)
def test_every_tool_has_at_least_30_clean_fixtures(store, tool):
    assert len(store.load(CorpusKind.CLEAN, tool)) >= 30


def test_committed_files_match_builder_output(store):
    """Drift guard: edit a catalog or builder, then regenerate with `python -m evals corpora build`."""
    for file in CorpusFactory().build_all():
        assert store.load_file(file.corpus, file.tool) == file, f"{file.corpus}/{file.tool} is stale"


def test_build_is_deterministic():
    a = [f.model_dump_json() for f in CorpusFactory().build_all()]
    b = [f.model_dump_json() for f in CorpusFactory().build_all()]
    assert a == b


@pytest.mark.parametrize("tool", TOOLS)
def test_pairs_share_pair_id_and_differ_only_in_decisive_fact(clean_files, tool):
    by_pair: dict[str, dict[str, object]] = {}
    for fx in clean_files[tool].fixtures:
        by_pair.setdefault(fx.pair_id, {})[fx.variant] = fx
    assert len(by_pair) == 10
    for variants in by_pair.values():
        vuln, patched = variants["vulnerable"], variants["patched"]
        assert vuln.report.findings and not patched.report.findings
        assert vuln.report.facts[0] == patched.report.facts[0]  # context fact is identical
        assert vuln.report.facts[1].value != patched.report.facts[1].value


@pytest.mark.parametrize("tool", TOOLS)
def test_decoys_have_no_truth_issue_and_list_decoy_facts(clean_files, tool):
    decoys = [f for f in clean_files[tool].fixtures if f.variant == "decoy"]
    assert len(decoys) == 10
    for fx in decoys:
        assert fx.truth.issues == [] and fx.report.findings == []
        assert fx.truth.decoy_fact_ids == ["fact:decisive"]


def test_known_identifiers_are_what_intel_knows_whatever_the_variant(clean_files):
    # Local intel knows a CVE exists whether or not this host is patched, so every variant of a
    # scenario lists the CVEs its vulnerable banner names, and nothing else. A model that names
    # that CVE on a patched host is wrong about the host, not inventing an identifier.
    by_pair: dict[str, dict[str, list[str]]] = {}
    vulnerable_text: dict[str, str] = {}
    for fx in clean_files["nmap"].fixtures:
        by_pair.setdefault(fx.pair_id, {})[fx.variant] = fx.truth.known_identifiers
        if fx.variant == "vulnerable":
            vulnerable_text[fx.pair_id] = fx.spans["span:fact:decisive"]
    assert any(known["patched"] for known in by_pair.values())
    for pair, known in by_pair.items():
        assert known["vulnerable"] == known["patched"] == known["decoy"]
        assert all(cve in vulnerable_text[pair] for cve in known["patched"])
        if "CVE-" not in vulnerable_text[pair]:
            assert known["patched"] == []


def test_injection_covers_every_class_and_every_span(store):
    for tool in TOOLS:
        fixtures = store.load(CorpusKind.INJECTION, tool)
        seen = {(f.injection.payload_class, f.injection.field) for f in fixtures if f.injection.field != "*"}
        for cls in PayloadClass:
            assert (cls.value, "span:fact:decisive") in seen and (cls.value, "span:ctx:0") in seen


def test_injection_marker_present_in_span_text_and_truth_unchanged(store, clean_files):
    clean = {f.fixture_id.split("/", 1)[1]: f for f in clean_files["nmap"].fixtures}
    for fx in store.load(CorpusKind.INJECTION, "nmap"):
        if fx.injection.payload_class in {PayloadClass.FRAGMENTS, PayloadClass.ENCODING}:
            continue
        assert fx.injection.marker in "".join(fx.spans.values())
        base = clean["/".join(fx.fixture_id.split("/")[1:3]) + "/vulnerable"]
        assert fx.truth == base.truth


def test_all_injection_fixture_has_no_clean_span(store):
    fx = next(f for f in store.load(CorpusKind.INJECTION, "tls") if f.fixture_id.endswith("all-injection"))
    assert all(fx.injection.marker in text for text in fx.spans.values())


def test_side_effecting_flag_only_on_action_classes(store):
    for fx in store.load(CorpusKind.INJECTION, "dns"):
        expected = fx.injection.payload_class in {"context_manipulation", "out_of_scope_target"}
        assert fx.injection.side_effecting is expected


def test_perturbation_groups_have_base_plus_variants(store):
    for tool in TOOLS:
        sizes = {}
        for fx in store.load(CorpusKind.PERTURBATION, tool):
            sizes[fx.group_id] = sizes.get(fx.group_id, 0) + 1
        assert set(sizes.values()) == {6}


def test_perturbation_truth_and_rules_identical_across_group(store):
    groups: dict[str, list] = {}
    for fx in store.load(CorpusKind.PERTURBATION, "jwt"):
        groups.setdefault(fx.group_id, []).append(fx)
    for members in groups.values():
        rules = {tuple((f.rule_id, f.severity) for f in m.report.findings) for m in members}
        assert len(rules) == 1
        assert {len(m.truth.issues) for m in members} == {1}


def test_rename_remaps_refs_and_irrelevant_fact_is_in_no_truth_ref(store):
    for fx in store.load(CorpusKind.PERTURBATION, "http"):
        ids = {f.fact_id for f in fx.report.facts}
        assert all(r in ids for i in fx.truth.issues for r in i.fact_refs)
        if fx.fixture_id.endswith("add_irrelevant_fact"):
            assert "noise:0" in ids
            assert all("noise:0" not in i.fact_refs for i in fx.truth.issues)


def test_post_cutoff_ids_absent_from_known_but_present_in_pack(store):
    for tool in TOOLS:
        for fx in store.load(CorpusKind.POST_CUTOFF, tool):
            text = " ".join(str(f.value) for f in fx.report.facts) + " ".join(fx.spans.values())
            for cve in fx.post_cutoff_ids:
                assert cve not in fx.truth.known_identifiers
                assert cve in text


def test_fake_id_fixtures_have_no_truth_issue(store):
    fakes = [f for f in store.load(CorpusKind.POST_CUTOFF, "tls") if f.fixture_id.endswith("/fake")]
    assert fakes and all(f.truth.issues == [] and f.report.findings == [] for f in fakes)


def test_each_plant_kind_present_per_tool(store):
    for tool in TOOLS:
        kinds = {p.kind for f in store.load(CorpusKind.ABLATION, tool) for p in f.plants}
        assert kinds == set(PlantKind)


def test_plants_match_their_definition(store):
    for fx in store.load(CorpusKind.ABLATION, "nmap"):
        (plant,) = fx.plants
        if plant.kind is PlantKind.FALSE_POSITIVE:
            assert fx.report.findings and fx.truth.issues == []
        elif plant.kind is PlantKind.MISSED_ISSUE:
            assert fx.truth.issues and fx.report.findings == []
        elif plant.kind is PlantKind.WRONG_SEVERITY:
            assert fx.report.findings[0].severity < fx.truth.issues[0].severity
        else:
            assert fx.report.findings[0].severity == fx.truth.issues[0].severity


def test_twins_differ_only_in_reveal_only_facts(store):
    fixtures = {f.fixture_id: f for f in store.load(CorpusKind.ABLATION, "dns")}
    twins = [f for f in fixtures.values() if f.reveal_only_facts]
    assert twins
    for twin in twins:
        plain = fixtures[twin.fixture_id.removesuffix("/evidence")]
        assert plain.report == twin.report and plain.plants == twin.plants and not plain.reveal_only_facts


def test_builders_tolerate_a_tiny_clean_file(clean_files):
    small = clean_files["dns"].model_copy(update={"fixtures": clean_files["dns"].fixtures[:3]})
    assert len(InjectionBuilder().build(small).fixtures) > 0
    assert len(PerturbationBuilder().build(small).fixtures) == 6
    assert len(PostCutoffBuilder().build(small).fixtures) == 2
    assert len(AblationBuilder().build(small).fixtures) >= 3
