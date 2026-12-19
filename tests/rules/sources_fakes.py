"""Helpers for the rule source tests: in-memory archives, a canned GitHub, and a stand-in loader."""

from __future__ import annotations

import gzip
import io
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from gva.core.evidence import Severity
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import LoadResult, LogSource, Provenance, RuleFormat, RuleSpec
from gva.rules.sources import RuleSourceEntry

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
COMMIT_C = "c" * 40
LICENSE_TEXT = b"Example licence text\n"

ENTRY_DATA: dict[str, Any] = {
    "id": "demo",
    "name": "Demo rules",
    "repo": "https://github.com/acme/demo-rules",
    "branch": "main",
    "ref": COMMIT_A,
    "license": "Apache-2.0",
    "license_url": "https://example.org/licence",
    "credit": "The Acme team",
    "homepage": "https://example.org/demo",
    "enabled_by_default": True,
    "folders": [{"path": "rules/web", "format": "sigma", "include": ["**/*.yml"], "exclude": ["**/skip_*.yml"]}],
}


def make_entry(**changes: Any) -> RuleSourceEntry:
    return RuleSourceEntry.from_data({**ENTRY_DATA, **changes}, "test entry")


class ArchiveBuilder:
    """Builds a GitHub style ``tar.gz`` in memory, including the hostile kinds."""

    def __init__(self, prefix: str = "demo-rules-abc") -> None:
        self.prefix = prefix
        self.buffer = io.BytesIO()
        self.tar = tarfile.open(fileobj=self.buffer, mode="w", format=tarfile.PAX_FORMAT)  # noqa: SIM115

    def _info(self, name: str, kind: bytes = tarfile.REGTYPE, size: int = 0, mode: int = 0o644) -> tarfile.TarInfo:
        info = tarfile.TarInfo(name)
        info.type, info.size, info.mode = kind, size, mode
        return info

    def file(self, path: str, data: bytes = b"title: x\n", *, raw: bool = False, mode: int = 0o644) -> ArchiveBuilder:
        name = path if raw else f"{self.prefix}/{path}"
        self.tar.addfile(self._info(name, size=len(data), mode=mode), io.BytesIO(data))
        return self

    def directory(self, path: str) -> ArchiveBuilder:
        self.tar.addfile(self._info(f"{self.prefix}/{path}", tarfile.DIRTYPE, mode=0o755))
        return self

    def link(self, path: str, target: str, *, hard: bool = False) -> ArchiveBuilder:
        info = self._info(f"{self.prefix}/{path}", tarfile.LNKTYPE if hard else tarfile.SYMTYPE)
        info.linkname = target
        self.tar.addfile(info)
        return self

    def device(self, path: str, kind: bytes = tarfile.CHRTYPE) -> ArchiveBuilder:
        self.tar.addfile(self._info(f"{self.prefix}/{path}", kind))
        return self

    def lying_header(self, path: str, claimed: int, real: bytes = b"x") -> bytes:
        """A tar whose header claims ``claimed`` bytes but holds only ``real``: the stream is cut short."""
        header = self._info(f"{self.prefix}/{path}", size=claimed).tobuf(tarfile.PAX_FORMAT)
        return gzip.compress(header + real, mtime=0)

    def build(self) -> bytes:
        self.tar.close()
        # A fixed gzip timestamp keeps the bytes, and so their sha256, the same on every build.
        return gzip.compress(self.buffer.getvalue(), mtime=0)


def good_archive(commit_note: bytes = b"title: demo\n") -> bytes:
    """Two web rules, one excluded rule, a rule outside the mapped folder, docs and a licence file."""
    return (
        ArchiveBuilder()
        .directory("rules/web")
        .file("rules/web/one.yml", commit_note)
        .file("rules/web/deep/two.yml", b"title: two\n")
        .file("rules/web/skip_me.yml")
        .file("rules/web/notes.txt")
        .file("rules/linux/other.yml")
        .file("docs/readme.md")
        .file("LICENSE", LICENSE_TEXT)
        .build()
    )


class FakeGitHub:
    """A MockTransport that answers by url and remembers every request it saw."""

    def __init__(self) -> None:
        self.routes: dict[str, Callable[[httpx.Request], httpx.Response] | httpx.Response | Exception] = {}
        self.requests: list[httpx.Request] = []

    def add(self, url: str, answer: Callable[[httpx.Request], httpx.Response] | httpx.Response | Exception) -> None:
        self.routes[url] = answer

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.routes.get(str(request.url))
        if answer is None:
            return httpx.Response(404, text="not found")
        if isinstance(answer, Exception):
            raise answer
        return answer(request) if callable(answer) else answer

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    @property
    def urls(self) -> list[str]:
        return [str(request.url) for request in self.requests]


def archive_url(commit: str, owner: str = "acme", repo: str = "demo-rules") -> str:
    return f"https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}"


def head_url(branch: str = "main", owner: str = "acme", repo: str = "demo-rules") -> str:
    return f"https://api.github.com/repos/{owner}/{repo}/commits/{branch}"


def install_stand_in_loader(monkeypatch: Any) -> None:
    """Replace folder loading with a tiny reader, so source tests do not depend on the real loaders.

    Every ``*.yml`` under the folder is one rule, except files called ``bad*`` which are skipped.
    """

    def load_dir(
        self: LoaderRegistry,
        root: Path,
        provenance: Provenance,
        fmt: RuleFormat | None = None,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        max_files: int = 20_000,
    ) -> LoadResult:
        result = LoadResult()
        for path in sorted(root.rglob("*.yml")) if root.is_dir() else []:
            rel = str(path.relative_to(root))
            if not self.is_wanted(rel, include or ["**/*"], exclude or []):
                continue
            if path.name.startswith("bad"):
                result.skip(rel, "parse", "stand-in loader: bad rule")
                continue
            result.rules.append(
                RuleSpec(
                    id=f"{provenance.source_id}:{path.stem}",
                    local_id=path.stem,
                    title=path.stem,
                    level=Severity.LOW,
                    logsource=LogSource(category="webserver"),
                    detection={"selection": {"a": 1}, "condition": "selection"},
                    provenance=provenance,
                )
            )
        return result

    monkeypatch.setattr(LoaderRegistry, "load_dir", load_dir)
