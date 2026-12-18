"""LocalFolderSource and source_for: listing, cursors, symlinks, special files and hostile paths."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr

from gva.errors import ConfigError
from gva.ingest.sources import LocalFolderSource, ObjectRef, SourceOptions, source_for


def make_tree(root: Path, files: dict[str, bytes]) -> None:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


async def test_lists_sorted_relative_keys(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"b/2.log": b"x", "a.log": b"yy", "b/1.log": b"z"})
    refs = await drain(LocalFolderSource(tmp_path))
    assert [r.key for r in refs] == ["a.log", "b/1.log", "b/2.log"]
    assert refs[0].size == 2
    assert refs[0].uri == (tmp_path / "a.log").as_uri()
    assert refs[0].modified is not None and refs[0].modified.tzinfo is not None


async def test_cursor_skips_keys_up_to_and_including(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"a": b"1", "b": b"2", "c": b"3"})
    refs = await drain(LocalFolderSource(tmp_path), cursor="b")
    assert [r.key for r in refs] == ["c"]


async def test_since_filters_by_mtime(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"old": b"1", "new": b"2"})
    two_days_ago = time.time() - 2 * 86400
    os.utime(tmp_path / "old", (two_days_ago, two_days_ago))
    since = datetime.now(UTC) - timedelta(days=1)
    refs = await drain(LocalFolderSource(tmp_path), since=since)
    assert [r.key for r in refs] == ["new"]


async def test_single_file_root(tmp_path: Path, drain, read_bytes) -> None:
    make_tree(tmp_path, {"trail.json": b"{}"})
    source = LocalFolderSource(tmp_path / "trail.json")
    refs = await drain(source)
    assert [r.key for r in refs] == ["trail.json"]
    assert await read_bytes(source, refs[0]) == b"{}"


def test_missing_root_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        LocalFolderSource(tmp_path / "nope")


async def test_symlinks_skipped_by_default_with_warning(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"real/a.log": b"1"})
    (tmp_path / "link.log").symlink_to(tmp_path / "real" / "a.log")
    (tmp_path / "linkdir").symlink_to(tmp_path / "real")
    source = LocalFolderSource(tmp_path)
    refs = await drain(source)
    assert [r.key for r in refs] == ["real/a.log"]
    assert any("symlink" in w for w in source.warnings)


async def test_symlink_loop_terminates_when_following(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"d/a.log": b"1"})
    (tmp_path / "d" / "loop").symlink_to(tmp_path / "d")
    (tmp_path / "d" / "up").symlink_to(tmp_path)
    source = LocalFolderSource(tmp_path, SourceOptions(follow_symlinks=True))
    refs = await asyncio.wait_for(drain(source), timeout=5)
    assert [r.key for r in refs] == ["d/a.log"]


async def test_symlink_escaping_root_refused_even_when_following(tmp_path: Path, drain) -> None:
    outside = tmp_path / "outside"
    make_tree(outside, {"secret.txt": b"s"})
    root = tmp_path / "root"
    make_tree(root, {"ok.log": b"1"})
    (root / "escape.txt").symlink_to(outside / "secret.txt")
    (root / "escapedir").symlink_to(outside)
    source = LocalFolderSource(root, SourceOptions(follow_symlinks=True))
    refs = await drain(source)
    assert [r.key for r in refs] == ["ok.log"]
    assert any("outside" in w for w in source.warnings)


async def test_followed_symlink_file_inside_root_is_listed(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"real/a.log": b"1"})
    (tmp_path / "z.log").symlink_to(tmp_path / "real" / "a.log")
    refs = await drain(LocalFolderSource(tmp_path, SourceOptions(follow_symlinks=True)))
    assert [r.key for r in refs] == ["real/a.log", "z.log"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
async def test_fifo_skipped_never_blocks(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"a.log": b"1"})
    os.mkfifo(tmp_path / "pipe")
    source = LocalFolderSource(tmp_path)
    refs = await asyncio.wait_for(drain(source), timeout=5)
    assert [r.key for r in refs] == ["a.log"]
    assert any("not a regular file" in w for w in source.warnings)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
async def test_open_refuses_fifo_swapped_in_after_listing(tmp_path: Path, drain, read_bytes) -> None:
    make_tree(tmp_path, {"a.log": b"1"})
    source = LocalFolderSource(tmp_path)
    (ref,) = await drain(source)
    (tmp_path / "a.log").unlink()
    os.mkfifo(tmp_path / "a.log")
    with pytest.raises(OSError):
        await asyncio.wait_for(read_bytes(source, ref), timeout=5)


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="root ignores permissions")
async def test_unreadable_dir_is_warning_not_crash(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"locked/a.log": b"1", "b.log": b"2"})
    (tmp_path / "locked").chmod(0)
    try:
        source = LocalFolderSource(tmp_path)
        refs = await drain(source)
        assert [r.key for r in refs] == ["b.log"]
        assert any("locked" in w for w in source.warnings)
    finally:
        (tmp_path / "locked").chmod(0o700)


async def test_open_streams_chunks_of_64k(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {"big.log": b"x" * (64 * 1024 * 2 + 5)})
    source = LocalFolderSource(tmp_path)
    (ref,) = await drain(source)
    sizes = [len(chunk) async for chunk in source.open(ref)]
    assert sizes == [65536, 65536, 5]


async def test_open_rejects_refs_escaping_root(tmp_path: Path, read_bytes) -> None:
    root = tmp_path / "root"
    make_tree(root, {"a": b"1"})
    make_tree(tmp_path, {"secret": b"s"})
    source = LocalFolderSource(root)
    for key in ["../secret", "/etc/passwd", "a/../../secret"]:
        with pytest.raises(ConfigError):
            await read_bytes(source, ObjectRef(uri="file:///x", key=key))


async def test_unicode_and_space_paths(tmp_path: Path, drain, read_bytes) -> None:
    make_tree(tmp_path, {"dir with space/journal ü 日本.log": b"ok"})
    source = LocalFolderSource(tmp_path)
    (ref,) = await drain(source)
    assert ref.key == "dir with space/journal ü 日本.log"
    assert await read_bytes(source, ref) == b"ok"


async def test_empty_folder_yields_nothing(tmp_path: Path, drain) -> None:
    assert await drain(LocalFolderSource(tmp_path)) == []


async def test_max_list_cap_warns(tmp_path: Path, drain) -> None:
    make_tree(tmp_path, {f"{i:03}.log": b"x" for i in range(20)})
    source = LocalFolderSource(tmp_path, SourceOptions(max_list=5))
    refs = await drain(source)
    assert [r.key for r in refs] == ["000.log", "001.log", "002.log", "003.log", "004.log"]
    assert any("max_list" in w for w in source.warnings)


def test_describe_and_identity(tmp_path: Path) -> None:
    source = LocalFolderSource(tmp_path)
    assert str(tmp_path) in source.describe()
    assert source.identity().startswith("local user ")


def test_source_for_local_paths(tmp_path: Path, settings) -> None:
    assert isinstance(source_for(str(tmp_path), settings), LocalFolderSource)
    assert isinstance(source_for(tmp_path.as_uri(), settings), LocalFolderSource)
    assert isinstance(source_for(tmp_path.as_uri(), settings, follow_symlinks=True), LocalFolderSource)


@pytest.mark.parametrize("uri", ["ftp://host/x", "http://x", "s4://b", "", "   "])
def test_source_for_unknown_scheme(uri: str, settings) -> None:
    with pytest.raises(ConfigError):
        source_for(uri, settings)


def test_unknown_option_rejected(tmp_path: Path, settings) -> None:
    with pytest.raises(ConfigError):
        source_for(str(tmp_path), settings, colour="blue")


def test_mfa_token_not_in_repr() -> None:
    options = SourceOptions(mfa_token=SecretStr("123456"))
    assert "123456" not in repr(options)
    assert "123456" not in options.model_dump_json()


def test_bad_option_values_rejected() -> None:
    with pytest.raises(ValueError):
        SourceOptions(max_list=0)
