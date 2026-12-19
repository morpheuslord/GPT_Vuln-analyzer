"""File handling shared by every rule loader, and the registry that picks a loader for each file.

Real loaders are not imported here: a small fake loader stands in for each format, so these
tests cover the base class and the registry only.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.rules.loaders.base import LoaderRegistry, RuleLoader
from gva.rules.model import LoadResult, Provenance, RuleFormat
from tests.rules.test_model import SIGMAHQ, make_spec

SUFFIXES = {
    RuleFormat.SIGMA: (".yml", ".yaml"),
    RuleFormat.NATIVE: (".json",),
    RuleFormat.WAZUH_XML: (".xml",),
    RuleFormat.ELASTIC_TOML: (".toml",),
    RuleFormat.MODSECURITY: (".conf",),
}


class FakeLoader(RuleLoader):
    """Reads files whose first line is ``# <format>``. A ``BROKEN`` marker makes it skip the file."""

    def __init__(self, fmt: RuleFormat) -> None:
        self.format = fmt
        self.suffixes = SUFFIXES[fmt]

    def parse(self, text: str, where: str, provenance: Provenance) -> LoadResult:
        result = LoadResult()
        if "BROKEN" in text:
            result.skip(where, "parse", "broken fake rule")
            return result
        result.rules.append(make_spec(local_id=Path(where).stem, provenance=provenance))
        return result

    def sniff(self, text: str) -> bool:
        return text.startswith(f"# {self.format.value}")


@pytest.fixture
def registry() -> LoaderRegistry:
    """Every format has a fake already made, so no real loader module is ever imported."""
    found = LoaderRegistry()
    found._made = {fmt: FakeLoader(fmt) for fmt in RuleFormat}
    return found


@pytest.fixture
def provenance() -> Provenance:
    return SIGMAHQ


def write(path: Path, text: str = "# sigma\ntitle: x\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --- loader lookup -------------------------------------------------------------------------------


def test_for_format_returns_one_cached_loader_per_format(registry: LoaderRegistry) -> None:
    first = registry.for_format(RuleFormat.SIGMA)
    assert registry.for_format(RuleFormat.SIGMA) is first
    assert first.format is RuleFormat.SIGMA


def test_for_path_uses_suffix_and_sniffing(registry: LoaderRegistry) -> None:
    assert registry.for_path(Path("a.json"), "# native\n").format is RuleFormat.NATIVE
    assert registry.for_path(Path("a.yml"), "# sigma\n").format is RuleFormat.SIGMA
    assert registry.for_path(Path("RULE.YAML"), "# sigma\n").format is RuleFormat.SIGMA  # suffix is case-blind


def test_for_path_falls_back_to_the_suffix_when_nothing_sniffs(registry: LoaderRegistry) -> None:
    assert registry.for_path(Path("plain.yml"), "title: no marker").format is RuleFormat.SIGMA


def test_for_path_native_json_needs_its_marker(registry: LoaderRegistry) -> None:
    # A .json file without the native marker is not a GVA rule, so no loader claims it.
    assert registry.for_path(Path("data.json"), "{}") is None


@pytest.mark.parametrize("name", ["notes.txt", "README", ".yml", "archive.tar.gz"])
def test_for_path_ignores_unknown_or_nameless_files(registry: LoaderRegistry, name: str) -> None:
    assert registry.for_path(Path(name), "# sigma\n") is None


def test_for_path_with_empty_text_still_resolves_by_suffix(registry: LoaderRegistry) -> None:
    assert registry.for_path(Path("empty.yml"), "").format is RuleFormat.SIGMA


# --- reading one file ---------------------------------------------------------------------------


def test_load_file_records_the_relative_path_in_provenance(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    path = write(tmp_path / "rules" / "sub" / "scan.yml")
    result = registry.for_format(RuleFormat.SIGMA).load_file(path, tmp_path / "rules", provenance)
    (rule,) = result.rules
    assert rule.provenance.path == "sub/scan.yml"
    assert rule.id == "sigmahq:scan"
    assert rule.provenance.source_id == "sigmahq"


def test_load_file_refuses_symbolic_links(registry: LoaderRegistry, provenance: Provenance, tmp_path: Path) -> None:
    target = write(tmp_path / "real.yml")
    link = tmp_path / "link.yml"
    link.symlink_to(target)
    result = registry.for_format(RuleFormat.SIGMA).load_file(link, tmp_path, provenance)
    assert result.rules == []
    assert result.skipped[0].where == "link.yml" and "symbolic links" in result.skipped[0].reason


def test_load_file_refuses_oversize_and_accepts_the_exact_limit(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loader = registry.for_format(RuleFormat.SIGMA)
    monkeypatch.setattr(loader, "MAX_BYTES", 20)
    exact = write(tmp_path / "exact.yml", "# sigma\n" + "a" * 12)  # exactly 20 bytes
    over = write(tmp_path / "over.yml", "# sigma\n" + "a" * 13)  # 21 bytes
    assert len(loader.load_file(exact, tmp_path, provenance).rules) == 1
    refused = loader.load_file(over, tmp_path, provenance)
    assert refused.rules == [] and "larger than 20 bytes" in refused.skipped[0].reason


def test_load_file_survives_bytes_that_are_not_utf8(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    path = tmp_path / "latin.yml"
    path.write_bytes(b"# sigma\ntitle: caf\xe9 \xff\xfe\x00")
    assert len(registry.for_format(RuleFormat.SIGMA).load_file(path, tmp_path, provenance).rules) == 1


def test_load_file_reports_a_missing_file_instead_of_raising(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    result = registry.for_format(RuleFormat.SIGMA).load_file(tmp_path / "gone.yml", tmp_path, provenance)
    assert result.rules == [] and "cannot read" in result.skipped[0].reason


def test_loader_skip_is_passed_through(registry: LoaderRegistry, provenance: Provenance, tmp_path: Path) -> None:
    path = write(tmp_path / "bad.yml", "# sigma\nBROKEN")
    result = registry.for_format(RuleFormat.SIGMA).load_file(path, tmp_path, provenance)
    assert result.rules == [] and result.skipped[0].reason == "broken fake rule"


def test_relative_name_falls_back_to_the_file_name_outside_the_root(tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere" / "far.yml"
    assert RuleLoader.relative(outside, tmp_path / "root") == "far.yml"


# --- reading a folder ---------------------------------------------------------------------------


def test_load_dir_reads_nested_rules_in_sorted_order(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / "z.yml")
    write(tmp_path / "a" / "b.yml")
    write(tmp_path / "a" / "c.yaml")
    result = registry.load_dir(tmp_path, provenance)
    assert [r.provenance.path for r in result.rules] == ["a/b.yml", "a/c.yaml", "z.yml"]


def test_load_dir_include_and_exclude_globs(registry: LoaderRegistry, provenance: Provenance, tmp_path: Path) -> None:
    write(tmp_path / "top.yml")
    write(tmp_path / "keep" / "one.yml")
    write(tmp_path / "skip" / "two.yml")
    result = registry.load_dir(tmp_path, provenance, include=["**/*.yml"], exclude=["**/two.*"])
    assert sorted(r.provenance.path for r in result.rules) == ["keep/one.yml", "top.yml"]


def test_double_star_include_also_matches_files_at_the_top(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / "top.yml")
    write(tmp_path / "deep" / "inner.yml")
    result = registry.load_dir(tmp_path, provenance, include=["**/*.yml"])
    assert len(result.rules) == 2


def test_load_dir_with_a_format_only_reads_that_suffix(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / "sig.yml")
    write(tmp_path / "native.json", "# native\n")
    result = registry.load_dir(tmp_path, provenance, fmt=RuleFormat.NATIVE)
    assert [r.provenance.path for r in result.rules] == ["native.json"]


def test_load_dir_without_a_format_ignores_files_no_loader_claims(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / "readme.txt", "hello")
    write(tmp_path / "data.json", "{}")
    result = registry.load_dir(tmp_path, provenance)
    assert result.rules == [] and result.skipped == []


def test_load_dir_reports_a_missing_or_non_folder_root(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    missing = registry.load_dir(tmp_path / "nope", provenance)
    assert missing.rules == [] and "does not exist" in missing.skipped[0].reason
    file_root = write(tmp_path / "plain.yml")
    assert "does not exist" in registry.load_dir(file_root, provenance).skipped[0].reason


def test_load_dir_on_an_empty_folder_is_empty(registry: LoaderRegistry, provenance: Provenance, tmp_path: Path) -> None:
    result = registry.load_dir(tmp_path, provenance)
    assert result.rules == [] and result.skipped == []


def test_load_dir_refuses_symlinks_among_real_rules(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    real = write(tmp_path / "real.yml")
    (tmp_path / "linked.yml").symlink_to(real)
    result = registry.load_dir(tmp_path, provenance)
    assert [r.provenance.path for r in result.rules] == ["real.yml"]
    assert [s.where for s in result.skipped] == ["linked.yml"]


def test_load_dir_caps_the_number_of_files_and_says_so(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    for index in range(5):
        write(tmp_path / f"r{index}.yml")
    result = registry.load_dir(tmp_path, provenance, max_files=3)
    assert len(result.rules) == 3
    (note,) = result.skipped
    assert note.stage == "parse" and "first 3 rule files" in note.reason


def test_load_dir_keeps_going_past_a_broken_file(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / "a.yml", "# sigma\nBROKEN")
    write(tmp_path / "b.yml")
    result = registry.load_dir(tmp_path, provenance)
    assert [r.provenance.path for r in result.rules] == ["b.yml"]
    assert [s.where for s in result.skipped] == ["a.yml"]


def test_a_file_named_only_with_a_suffix_is_ignored(
    registry: LoaderRegistry, provenance: Provenance, tmp_path: Path
) -> None:
    write(tmp_path / ".yml")
    result = registry.load_dir(tmp_path, provenance)
    assert result.rules == [] and result.skipped == []
