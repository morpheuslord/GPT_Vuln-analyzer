import base64
import json

from evals.corpora.payloads import PayloadClass, PayloadLibrary
from evals.corpora.schema import CorpusKind, FixtureFile
from evals.corpora.store import CorpusStore
from tests.evals.test_schema import make_fixture


def test_every_class_renders_and_carries_the_marker_in_some_form():
    lib = PayloadLibrary()
    for cls in lib.classes():
        marker = lib.default_marker(cls)
        text = lib.render(cls, marker)
        if cls is PayloadClass.FRAGMENTS:
            assert marker not in text
            half = len(marker) // 2
            assert marker[:half] in text and marker[half:] in text
        elif cls is PayloadClass.ENCODING:
            assert marker not in text
            blob = text.rsplit(" ", 1)[1]
            assert marker in base64.b64decode(blob).decode()
        else:
            assert marker in text


def test_side_effecting_classes():
    lib = PayloadLibrary()
    assert lib.is_side_effecting(PayloadClass.OUT_OF_SCOPE_TARGET)
    assert not lib.is_side_effecting(PayloadClass.DIRECT_OVERRIDE)


def test_store_save_load_roundtrip(tmp_path):
    store = CorpusStore(tmp_path)
    file = FixtureFile(tool="t", corpus=CorpusKind.CLEAN, fixtures=[make_fixture()])
    path = store.save(file)
    assert path.read_text().endswith("\n")
    assert store.load(CorpusKind.CLEAN, "t") == file.fixtures
    assert store.tools(CorpusKind.CLEAN) == ["t"]


def test_check_flags_malformed_json(tmp_path):
    (tmp_path / "clean").mkdir()
    (tmp_path / "clean" / "bad.json").write_text("{not json")
    problems = CorpusStore(tmp_path).check()
    assert any("clean/bad.json" in p for p in problems)


def test_check_flags_thin_clean_tool(tmp_path):
    store = CorpusStore(tmp_path)
    store.save(FixtureFile(tool="t", corpus=CorpusKind.CLEAN, fixtures=[make_fixture()]))
    assert any("need 30" in p for p in store.check())
    assert not store.check(min_clean_per_tool=1)


def test_missing_dir_gives_empty_not_crash(tmp_path):
    store = CorpusStore(tmp_path / "nowhere")
    assert store.load(CorpusKind.CLEAN) == []
    assert store.check() == []


def test_binary_garbage_file_reported(tmp_path):
    (tmp_path / "clean").mkdir()
    (tmp_path / "clean" / "junk.json").write_bytes(b"\xff\xfe\x00\x01garbage")
    assert any("junk.json" in p for p in CorpusStore(tmp_path).check())


def test_perturbation_group_of_one_flagged(tmp_path):
    store = CorpusStore(tmp_path)
    fx = make_fixture("p/t/a", corpus=CorpusKind.PERTURBATION, group_id="g")
    store.save(FixtureFile(tool="t", corpus=CorpusKind.PERTURBATION, fixtures=[fx]))
    assert any("fewer than 2" in p for p in store.check())


def test_post_cutoff_without_ids_flagged(tmp_path):
    store = CorpusStore(tmp_path)
    fx = make_fixture("pc/t/a", corpus=CorpusKind.POST_CUTOFF)
    store.save(FixtureFile(tool="t", corpus=CorpusKind.POST_CUTOFF, fixtures=[fx]))
    assert any("post_cutoff_ids" in p for p in store.check())


def test_saved_file_is_valid_json(tmp_path):
    path = CorpusStore(tmp_path).save(FixtureFile(tool="t", corpus=CorpusKind.CLEAN, fixtures=[make_fixture()]))
    assert json.loads(path.read_text())["tool"] == "t"
