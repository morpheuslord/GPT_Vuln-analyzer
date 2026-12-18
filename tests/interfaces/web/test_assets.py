"""``WebAssets``: is the built web UI there, and what to do when it is not."""

from __future__ import annotations

from pathlib import Path

import pytest

from gva.errors import ConfigError
from gva.interfaces.web import BUILD_COMMAND, WebAssets


def test_default_root_is_the_static_folder_next_to_the_module() -> None:
    root = WebAssets().root
    assert root.name == "static"
    assert root.parent.name == "web"
    assert root.parent.parent.name == "interfaces"


def test_missing_folder_is_not_built(tmp_path: Path) -> None:
    assert WebAssets(tmp_path / "nowhere").is_built() is False


def test_empty_folder_is_not_built(tmp_path: Path) -> None:
    assert WebAssets(tmp_path).is_built() is False


def test_folder_with_index_is_built(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<!doctype html>", encoding="utf-8")
    assets = WebAssets(tmp_path)
    assert assets.is_built() is True
    assert assets.require_built() == tmp_path / "index.html"


def test_index_that_is_a_directory_is_not_built(tmp_path: Path) -> None:
    (tmp_path / "index.html").mkdir()
    assert WebAssets(tmp_path).is_built() is False


def test_symlinked_index_is_not_built(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere.html"
    elsewhere.write_text("<!doctype html>", encoding="utf-8")
    root = tmp_path / "static"
    root.mkdir()
    try:
        (root / "index.html").symlink_to(elsewhere)
    except (OSError, NotImplementedError):
        pytest.skip("this file system cannot make symlinks")
    assert WebAssets(root).is_built() is False


def test_index_only_in_a_subfolder_is_not_built(tmp_path: Path) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "index.html").write_text("x", encoding="utf-8")
    assert WebAssets(tmp_path).is_built() is False


def test_require_built_names_the_exact_build_command(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as caught:
        WebAssets(tmp_path).require_built()
    assert BUILD_COMMAND in str(caught.value)
    assert "cd web && npm ci && npm run build" in str(caught.value)


def test_a_file_where_the_folder_should_be_is_not_built(tmp_path: Path) -> None:
    blocker = tmp_path / "static"
    blocker.write_text("not a folder", encoding="utf-8")
    assert WebAssets(blocker).is_built() is False
