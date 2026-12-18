"""FileRoot keeps every local file named in a tool's inputs inside one folder (servers only)."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

import pytest
from pydantic import BaseModel, Field

from gva.core.tool import FileRoot
from gva.errors import ConfigError


class Nested(BaseModel):
    spec_path: Path | None = None


class Inputs(BaseModel):
    path: Path | None = None
    paths: list[Path] = Field(default_factory=list)
    nested: Nested = Field(default_factory=Nested)
    uri: str = Field("s3://bucket/prefix", json_schema_extra={"local_path": True})
    label: str = "/etc/passwd"  # a plain string that is not marked as a path is never read as one


@pytest.fixture
def root(tmp_path: Path) -> FileRoot:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "a.pcap").write_bytes(b"")
    return FileRoot(tmp_path)


# Good: files inside the root, remote URLs, no files at all.
def test_files_inside_the_root_pass(root: FileRoot) -> None:
    inside = root.root / "data" / "a.pcap"
    root.check("t", Inputs(path=inside, paths=[inside], nested=Nested(spec_path=inside), uri=f"file://{inside}"))


def test_remote_urls_and_unmarked_strings_are_not_files(root: FileRoot) -> None:
    root.check("t", Inputs(uri="gs://bucket/logs"))
    root.check("t", Inputs())


def test_missing_file_inside_the_root_passes(root: FileRoot) -> None:
    root.check("t", Inputs(path=root.root / "not-yet-written.json"))


# Bad: files outside the root, wherever they sit in the inputs.
@pytest.mark.parametrize(
    "inputs",
    [
        Inputs(path=Path("/etc/passwd")),
        Inputs(paths=[Path("/etc/shadow")]),
        Inputs(nested=Nested(spec_path=Path("/root/.ssh/id_rsa"))),
        Inputs(uri="/var/log/auth.log"),
        Inputs(uri="file:///etc/passwd"),
        Inputs(uri="FILE:///etc/passwd"),
    ],
)
def test_files_outside_the_root_refused(root: FileRoot, inputs: Inputs) -> None:
    with pytest.raises(ConfigError):
        root.check("t", inputs)


def test_error_names_the_field_never_the_value(root: FileRoot) -> None:
    with pytest.raises(ConfigError) as info:
        root.check("pcap", Inputs(nested=Nested(spec_path=Path("/secret/place"))))
    assert "nested.spec_path" in str(info.value) and "/secret/place" not in str(info.value)


# Hostile: traversal, symlinks, odd bytes.
def test_dot_dot_out_of_the_root_refused(root: FileRoot) -> None:
    with pytest.raises(ConfigError):
        root.check("t", Inputs(path=root.root / "data" / ".." / ".." / "etc"))


def test_symlink_leading_out_of_the_root_refused(root: FileRoot) -> None:
    (root.root / "data" / "out").symlink_to("/etc")
    with pytest.raises(ConfigError):
        root.check("t", Inputs(path=root.root / "data" / "out" / "passwd"))


def test_symlink_loop_does_not_crash(root: FileRoot) -> None:
    loop = root.root / "loop"
    os.symlink(loop, loop)
    # Python versions differ on whether a loop resolves; either way the check must not crash.
    with contextlib.suppress(ConfigError):
        root.check("t", Inputs(path=loop / "x"))


def test_null_byte_refused_not_crashed(root: FileRoot) -> None:
    with pytest.raises(ConfigError):
        root.check("t", Inputs.model_construct(path=Path("/tmp/x\x00y")))


# Absurd: very deep or very wide inputs do not run away.
def test_values_nested_past_the_limit_are_refused_not_skipped(root: FileRoot) -> None:
    deep: object = Path("/etc/passwd")
    for _ in range(FileRoot.MAX_DEPTH + 5):
        deep = [deep]
    with pytest.raises(ConfigError, match="nested too deeply"):
        root.check("t", Inputs.model_construct(paths=deep))


def test_many_files_inside_the_root_pass(root: FileRoot) -> None:
    root.check("t", Inputs(paths=[root.root / f"f{i}" for i in range(5000)]))
