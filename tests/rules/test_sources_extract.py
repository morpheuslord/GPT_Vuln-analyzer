"""Unpacking a downloaded archive: only the mapped folders, and every hostile shape refused."""

from __future__ import annotations

import gzip
import io
import stat
import time
from pathlib import Path

import httpx
import pytest

from gva.rules.audit import RulesLog
from gva.rules.sources import ArchiveRefused, ExtractLimits, SourceFetcher
from gva.settings import Settings
from tests.rules.sources_fakes import LICENSE_TEXT, ArchiveBuilder, good_archive, make_entry


@pytest.fixture
def log() -> RulesLog:
    settings = Settings()
    return RulesLog.default(settings)


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    path = tmp_path / "dest"
    path.mkdir()
    return path


def fetcher(log: RulesLog, tmp_path: Path, **limits: int) -> SourceFetcher:
    # Extraction never calls out; a mock transport keeps the client from holding a real connection pool.
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(404)))
    return SourceFetcher(client, log, tmp_path / "rules", ExtractLimits(**limits))


def files_under(root: Path) -> set[str]:
    return {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}


def errors(log: RulesLog) -> list[dict]:
    return log.tail(100, kind="extract", level="error")


class TestKeepsOnlyWhatIsMapped:
    def test_mapped_folder_and_licence_are_kept(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        kept, rejected = fetcher(log, tmp_path).extract(good_archive(), make_entry(), dest)
        assert files_under(dest) == {"rules/web/one.yml", "rules/web/deep/two.yml", "LICENSE"}
        assert (kept, rejected) == (3, [])
        assert (dest / "LICENSE").read_bytes() == LICENSE_TEXT

    def test_extraction_is_logged_with_counts_and_time(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        fetcher(log, tmp_path).extract(good_archive(), make_entry(), dest)
        (event,) = log.tail(10, kind="extract")
        assert event["files"] == 3 and event["source"] == "demo" and "duration_ms" in event and event["bytes"] > 0

    def test_an_archive_with_no_members_is_refused(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        with pytest.raises(ArchiveRefused, match="could not be read"):
            fetcher(log, tmp_path).extract(ArchiveBuilder().build(), make_entry(), dest)

    def test_an_archive_with_nothing_mapped_keeps_zero_files(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("docs/readme.md").build()
        assert fetcher(log, tmp_path).extract(archive, make_entry(), dest) == (0, [])

    def test_unicode_and_odd_but_safe_names(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        builder = ArchiveBuilder().file("rules/web/régle é.yml").file("rules/web/.hidden.yml")
        builder.file("rules/web/a b/c.yml")
        kept, _ = fetcher(log, tmp_path).extract(builder.build(), make_entry(), dest)
        assert kept == 3

    def test_licence_names_only_count_at_the_repository_root(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("NOTICE").file("COPYING.txt").file("sub/LICENSE").file("license.md")
        fetcher(log, tmp_path).extract(archive.build(), make_entry(), dest)
        assert files_under(dest) == {"NOTICE", "COPYING.txt", "license.md"}

    def test_files_are_never_executable(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("rules/web/run.yml", mode=0o4755).build()
        fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert not (dest / "rules/web/run.yml").stat().st_mode & (stat.S_IXUSR | stat.S_ISUID)

    def test_ten_thousand_empty_files_are_fine_under_the_real_limit(
        self, log: RulesLog, tmp_path: Path, dest: Path
    ) -> None:
        builder = ArchiveBuilder()
        for number in range(10_000):
            builder.file(f"rules/web/r{number}.yml", b"")
        kept, _ = fetcher(log, tmp_path).extract(builder.build(), make_entry(), dest)
        assert kept == 10_000


class TestOversizeFilesAreSkippedAndListed:
    def test_one_big_file_is_skipped_and_the_rest_kept(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("rules/web/big.yml", b"x" * 2000).file("rules/web/ok.yml").build()
        kept, rejected = fetcher(log, tmp_path, file_bytes=1000).extract(archive, make_entry(), dest)
        assert kept == 1 and files_under(dest) == {"rules/web/ok.yml"}
        assert [(r.where, r.stage) for r in rejected] == [("rules/web/big.yml", "extract")]
        assert any("big.yml" in e["message"] for e in log.tail(20, kind="extract", level="warning"))

    def test_a_file_exactly_at_the_limit_is_kept(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("rules/web/edge.yml", b"x" * 1000).build()
        assert fetcher(log, tmp_path, file_bytes=1000).extract(archive, make_entry(), dest)[0] == 1

    def test_too_deep_paths_are_skipped(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        deep = "rules/web/" + "/".join(["d"] * 20) + "/x.yml"
        kept, rejected = fetcher(log, tmp_path).extract(ArchiveBuilder().file(deep).build(), make_entry(), dest)
        assert kept == 0 and rejected[0].reason == "too deep"


class TestHostileArchivesAreRefused:
    @pytest.mark.parametrize(
        "name",
        [
            "/etc/cron.d/evil",
            "../evil.yml",
            "demo-rules-abc/../../evil.yml",
            "demo-rules-abc/rules/web/../../../evil.yml",
            "demo-rules-abc/rules/web/a\\b.yml",
            "C:/Windows/evil.yml",
            "demo-rules-abc/rules/web/ctl\x07.yml",
            "demo-rules-abc/rules/web/del\x7f.yml",
            "demo-rules-abc/rules/web/csi\x9b2J.yml",
        ],
    )
    def test_extract_refuses_unsafe_paths(self, log: RulesLog, tmp_path: Path, dest: Path, name: str) -> None:
        archive = ArchiveBuilder().file("rules/web/fine.yml").file(name, raw=True).build()
        with pytest.raises(ArchiveRefused, match="unsafe path"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert errors(log)
        assert not (tmp_path / "evil.yml").exists() and not list(tmp_path.rglob("evil*"))

    def test_extract_refuses_unsafe_paths_even_outside_the_mapped_folders(
        self, log: RulesLog, tmp_path: Path, dest: Path
    ) -> None:
        archive = ArchiveBuilder().file("docs/../../evil.txt").build()
        with pytest.raises(ArchiveRefused):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)

    def test_odd_names_outside_the_mapped_folders_are_skipped_not_fatal(
        self, log: RulesLog, tmp_path: Path, dest: Path
    ) -> None:
        archive = (
            ArchiveBuilder()
            .file("rules/web/one.yml")
            .file("docs/a\\b.md")
            .file("docs/esc\x9b.md")
            .file("docs/del\x7f.md")
            .build()
        )
        kept, _ = fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert kept == 1 and files_under(dest) == {"rules/web/one.yml"}

    def test_names_differing_only_in_case_are_skipped_with_a_reason(
        self, log: RulesLog, tmp_path: Path, dest: Path
    ) -> None:
        archive = ArchiveBuilder().file("rules/web/Rule.yml").file("rules/web/rule.yml").build()
        kept, rejected = fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert kept == 1 and "letter case" in rejected[0].reason

    def test_extract_refuses_symlink(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().link("rules/web/secret.yml", "/etc/passwd").build()
        with pytest.raises(ArchiveRefused, match="links and devices"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert errors(log) and not files_under(dest)

    def test_extract_refuses_hardlink(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("rules/web/a.yml").link("rules/web/b.yml", "rules/web/a.yml", hard=True).build()
        with pytest.raises(ArchiveRefused, match="links and devices"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)

    @pytest.mark.parametrize("kind", [b"3", b"4", b"6"], ids=["char-device", "block-device", "fifo"])
    def test_extract_refuses_devices(self, log: RulesLog, tmp_path: Path, dest: Path, kind: bytes) -> None:
        archive = ArchiveBuilder().device("rules/web/dev.yml", kind).build()
        with pytest.raises(ArchiveRefused, match="links and devices"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)

    def test_a_licence_file_that_is_a_symlink_is_refused(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().link("LICENSE", "/etc/shadow").build()
        with pytest.raises(ArchiveRefused):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)

    def test_links_outside_the_kept_folders_are_ignored(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().link("docs/shortcut", "/etc/passwd").file("rules/web/ok.yml").build()
        assert fetcher(log, tmp_path).extract(archive, make_entry(), dest)[0] == 1
        assert files_under(dest) == {"rules/web/ok.yml"}

    def test_extract_refuses_oversize_file_count(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        builder = ArchiveBuilder()
        for number in range(11):
            builder.file(f"rules/web/r{number}.yml", b"")
        with pytest.raises(ArchiveRefused, match="more than 10 files"):
            fetcher(log, tmp_path, files=10).extract(builder.build(), make_entry(), dest)
        assert errors(log)

    def test_extract_refuses_total_declared_size(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        builder = ArchiveBuilder()
        for number in range(5):
            builder.file(f"rules/web/r{number}.yml", b"x" * 400)
        with pytest.raises(ArchiveRefused, match="to extract"):
            fetcher(log, tmp_path, extracted_bytes=1000, file_bytes=500).extract(builder.build(), make_entry(), dest)

    def test_extract_refuses_a_two_gigabyte_declared_size(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().lying_header("rules/web/huge.yml", 2 * 1024**3)
        with pytest.raises(ArchiveRefused, match="declares"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert not files_under(dest)

    @pytest.mark.parametrize("claimed", [1 << 33, 1 << 40, (1 << 63) - 1])
    def test_a_huge_declared_size_in_an_unmapped_folder_is_refused_fast(
        self, log: RulesLog, tmp_path: Path, dest: Path, claimed: int
    ) -> None:
        # Found by fuzzing: a skipped member is still read past, which took hours for a terabyte claim.
        archive = ArchiveBuilder().lying_header("docs/huge.md", claimed)
        started = time.monotonic()
        with pytest.raises(ArchiveRefused, match="more than the stream may hold"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert time.monotonic() - started < 5

    def test_extract_refuses_gzip_bomb(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        # Tiny to download, huge to expand: many files of zeros, each fine alone, well past the stream cap.
        builder = ArchiveBuilder()
        for number in range(30):
            builder.file(f"data/zeros{number}.bin", b"\0" * 100_000)
        archive = builder.build()
        assert len(archive) < 10_000
        with pytest.raises(ArchiveRefused, match="expands to more than"):
            fetcher(log, tmp_path, stream_bytes=500_000).extract(archive, make_entry(), dest)
        assert errors(log)

    def test_one_member_declaring_more_than_the_stream_cap_is_refused(
        self, log: RulesLog, tmp_path: Path, dest: Path
    ) -> None:
        archive = ArchiveBuilder().file("data/zeros.bin", b"\0" * 3_000_000).build()
        with pytest.raises(ArchiveRefused, match="more than the stream may hold"):
            fetcher(log, tmp_path, stream_bytes=500_000).extract(archive, make_entry(), dest)
        assert errors(log)

    def test_extract_refuses_duplicate_members(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = ArchiveBuilder().file("rules/web/a.yml", b"one").file("rules/web/a.yml", b"two").build()
        with pytest.raises(ArchiveRefused, match="twice"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)

    def test_a_planted_symlink_in_dest_cannot_redirect_a_write(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (dest / "rules").symlink_to(outside)
        archive = ArchiveBuilder().file("rules/web/a.yml").build()
        with pytest.raises(ArchiveRefused, match="outside"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert not list(outside.rglob("*.yml"))


class TestBrokenInput:
    @pytest.mark.parametrize(
        "archive",
        [b"", b"not gzip at all", b"\x1f\x8b\x08\x00garbage", gzip.compress(b"not a tar" * 100)],
        ids=["empty", "text", "bad-gzip", "gzip-of-junk"],
    )
    def test_unreadable_archives_are_refused(self, log: RulesLog, tmp_path: Path, dest: Path, archive: bytes) -> None:
        with pytest.raises(ArchiveRefused, match="could not be read"):
            fetcher(log, tmp_path).extract(archive, make_entry(), dest)
        assert errors(log)

    def test_truncated_archive_is_refused(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        archive = good_archive()
        with pytest.raises(ArchiveRefused):
            fetcher(log, tmp_path).extract(archive[: len(archive) // 2], make_entry(), dest)

    def test_a_zip_is_not_a_tar_gz(self, log: RulesLog, tmp_path: Path, dest: Path) -> None:
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.writestr("demo/rules/web/a.yml", "title: x")
        with pytest.raises(ArchiveRefused):
            fetcher(log, tmp_path).extract(buffer.getvalue(), make_entry(), dest)
