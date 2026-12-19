"""Upstream rule sources: the list of them, safe fetching, installs and re-indexing.

``rules/sources.toml`` (bundled with the package, and published in the repository) says which
upstream rule repositories GVA knows about, pinned to a commit. ``gva rules update`` downloads
the pinned archive over https from GitHub, unpacks only the mapped folders and the licence files,
and installs them under ``<data_dir>/rules/sources/<id>/<commit>/``. Nothing from the archive is
ever executed. Every step (fetch, extract, install, index) is written to the rules log with the
url, byte count, sha256, commit, counts and duration, so the user can always see what happened.

Rules that were fetched stay on disk after the first update, so ``--offline`` can re-index them.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
import tomllib
import unicodedata
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Literal
from urllib.parse import quote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from gva import __version__
from gva.errors import ConfigError, IntelUnavailable
from gva.intel.feeds.base import FeedLoader, FeedSource, Rows, size_text
from gva.intel.store import FETCHED_SUFFIX, IntelStore, Snapshot
from gva.rules.audit import RulesLog
from gva.rules.loaders.base import LoaderRegistry
from gva.rules.model import (
    GVA_SOURCE,
    LOCAL_SOURCE,
    SOURCE_ID,
    LoadResult,
    LogSource,
    Provenance,
    RuleFormat,
    SkipReason,
)

if TYPE_CHECKING:
    from gva.settings import Settings

__all__ = [
    "ArchiveRefused",
    "ExtractLimits",
    "InstalledSource",
    "RuleSourceEntry",
    "RuleSpecCache",
    "SourceFetcher",
    "SourceFolder",
    "SourceIndex",
    "SourceManager",
    "SourceUpdate",
    "UpdateReport",
]

# Only these hosts are ever contacted: GitHub, its archive host, its API and its raw file host.
ALLOWED_HOSTS = frozenset({"github.com", "codeload.github.com", "api.github.com", "raw.githubusercontent.com"})
SPDX_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*(?: (?:AND|OR|WITH) [A-Za-z0-9][A-Za-z0-9.+-]*)*$")
COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
BRANCH_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
LICENSE_NAME = re.compile(r"^(LICEN[CS]E|NOTICE|COPYING)([._-][^/\\]*)?$", re.IGNORECASE)
# A real licence text is a few tens of kB; anything bigger is not hashed.
MAX_LICENSE_BYTES = 1_000_000
MANIFEST = "manifest.json"
MAX_INDEX_BYTES = 1_000_000
# The parsed rules of one install, saved at update time. Bump the layout when the loaders or RuleSpec change shape.
SPEC_CACHE = "specs-cache.json"
SPEC_CACHE_LAYOUT = 1
MAX_SPEC_CACHE_BYTES = 256_000_000
MAX_PATH_DEPTH = 16
KEEP_INSTALLS = 2
# Temp and backup folders younger than this may belong to a run still going, so pruning leaves them alone.
LEFTOVER_MINUTES = 30
# What a remote source list may change on a source the bundled list already knows.
REMOTE_MAY_CHANGE = frozenset({"ref", "folders"})
LOGGED_REJECTS = 200


class ArchiveRefused(IntelUnavailable):
    """The archive broke a safety rule, so nothing from it is installed."""


class ExtractLimits(BaseModel):
    """How much a downloaded archive may hold. Tests use small values; the defaults are the real limits."""

    archive_bytes: int = 200_000_000
    extracted_bytes: int = 500_000_000
    # Everything the archive expands to while it is read, kept or not. Guards against gzip bombs.
    stream_bytes: int = 1_000_000_000
    files: int = 20_000
    file_bytes: int = 1_000_000


# ---- the source list ------------------------------------------------------------------


class SourceFolder(BaseModel):
    """One folder of an upstream repository and how to read what is in it."""

    model_config = ConfigDict(extra="forbid")

    path: str
    format: RuleFormat
    fieldmap: str | None = None
    include: list[str] = Field(default_factory=lambda: ["**/*"])
    exclude: list[str] = Field(default_factory=list)
    logsource: LogSource | None = None

    @field_validator("path")
    @classmethod
    def _plain_path(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        parts = value.split("/")
        plain = all(part not in ("", ".", "..") for part in parts)
        if not value or value.startswith("/") or "\\" in value or "\0" in value or not plain:
            raise ValueError("folder path must be a plain relative path inside the repository")
        if re.match(r"^[A-Za-z]:", value):
            raise ValueError("folder path must be relative")
        return value

    def wants(self, repo_path: str) -> bool:
        """Does this repository path sit inside the folder and pass its include and exclude globs?"""
        if not repo_path.startswith(self.path + "/"):
            return False
        return LoaderRegistry._wanted(repo_path[len(self.path) + 1 :], self.include, self.exclude)


class RuleSourceEntry(BaseModel):
    """One upstream rule repository, pinned to a commit, with its licence and credit."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str = Field(min_length=1, max_length=120)
    repo: str
    # The branch ``--latest`` follows. ``ref`` is what is installed otherwise.
    branch: str = "main"
    ref: str
    # False when the weekly pin bump must leave this entry alone (it is moved by hand).
    auto_bump: bool = True
    license: str
    license_url: str
    # The licence file at the repository root, and its sha256 when the pin was written.
    license_file: str = "LICENSE"
    license_sha256: str | None = None
    credit: str = Field(min_length=1, max_length=300)
    homepage: str
    enabled_by_default: bool
    note: str = ""
    folders: list[SourceFolder] = Field(min_length=1)

    @field_validator("id")
    @classmethod
    def _source_id(cls, value: str) -> str:
        if not SOURCE_ID.fullmatch(value):
            raise ValueError("id must match ^[a-z0-9][a-z0-9_-]{1,31}$")
        if value in (GVA_SOURCE, LOCAL_SOURCE):
            raise ValueError(f"id '{value}' is reserved")
        return value

    @field_validator("repo")
    @classmethod
    def _github_https_repo(cls, value: str) -> str:
        parsed = urlparse(value.strip())
        if parsed.scheme.lower() != "https":
            raise ValueError("repo must be an https URL; http is refused")
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (parsed.hostname or "").lower() != "github.com" or parsed.username or port not in (None, 443):
            raise ValueError("repo must be on github.com")
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) != 2 or parsed.query or parsed.fragment or not all(REPO_PART.fullmatch(p) for p in parts):
            raise ValueError("repo must look like https://github.com/<owner>/<repo>")
        if any(part in (".", "..") for part in parts):
            raise ValueError("repo must look like https://github.com/<owner>/<repo>")
        return f"https://github.com/{parts[0]}/{parts[1]}"

    @field_validator("ref")
    @classmethod
    def _commit(cls, value: str) -> str:
        if not COMMIT_SHA.fullmatch(value):
            raise ValueError("ref must be a full 40 character lowercase commit sha")
        return value

    @field_validator("branch")
    @classmethod
    def _branch(cls, value: str) -> str:
        if not BRANCH_NAME.fullmatch(value) or ".." in value or value.endswith(("/", ".lock")):
            raise ValueError("branch is not a plain branch name")
        return value

    @field_validator("license")
    @classmethod
    def _spdx(cls, value: str) -> str:
        if not SPDX_ID.fullmatch(value):
            raise ValueError("license must be an SPDX identifier such as Apache-2.0")
        return value

    @field_validator("license_url", "homepage")
    @classmethod
    def _https_url(cls, value: str) -> str:
        parsed = urlparse(value.strip())
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("must be an https URL")
        return value.strip()

    @field_validator("license_file")
    @classmethod
    def _license_file(cls, value: str) -> str:
        if not LICENSE_NAME.fullmatch(value):
            raise ValueError("license_file must be a LICENSE, NOTICE or COPYING file at the repository root")
        return value

    @field_validator("license_sha256")
    @classmethod
    def _license_hash(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("license_sha256 must be 64 lowercase hex characters")
        return value

    @property
    def owner_repo(self) -> tuple[str, str]:
        owner, name = urlparse(self.repo).path.strip("/").split("/")
        return owner, name

    @classmethod
    def from_data(cls, data: Any, where: str) -> RuleSourceEntry:
        """Build one entry from loose data, turning every problem into a ``ConfigError`` that names ``where``."""
        if not isinstance(data, dict):
            raise ConfigError(f"{where}: a source must be a table of settings")
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in err['loc']) or 'entry'}: {err['msg']}" for err in exc.errors()[:5]
            )
            raise ConfigError(f"{where}: {problems}") from exc


class SourceIndex(BaseModel):
    """The whole source list."""

    version: int
    sources: list[RuleSourceEntry]

    @classmethod
    def parse(cls, text: str, where: str) -> SourceIndex:
        """Read a ``sources.toml``. Any problem, in any entry, is a ``ConfigError``: a half-trusted list is not used."""
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{where}: not valid TOML ({exc})") from exc
        if data.get("version") != 1:
            raise ConfigError(f"{where}: unsupported source list version {data.get('version')!r}")
        raw = data.get("sources")
        if not isinstance(raw, list) or not raw:
            raise ConfigError(f"{where}: the list holds no sources")
        entries = [RuleSourceEntry.from_data(item, f"{where}: source #{number}") for number, item in enumerate(raw, 1)]
        seen: set[str] = set()
        for entry in entries:
            if entry.id in seen:
                raise ConfigError(f"{where}: source id '{entry.id}' appears twice")
            seen.add(entry.id)
        return cls(version=1, sources=entries)

    @classmethod
    def bundled(cls) -> SourceIndex:
        """The list shipped inside the package."""
        text = (resources.files("gva.data") / "rules" / "sources.toml").read_text(encoding="utf-8")
        return cls.parse(text, "bundled rules/sources.toml")


# ---- what is installed ----------------------------------------------------------------


class InstalledSource(BaseModel):
    """One downloaded and unpacked source, as recorded in its ``manifest.json``."""

    entry: RuleSourceEntry
    commit: str
    archive_sha256: str
    fetched_at: datetime
    root: Path
    files_kept: int
    rejected: list[SkipReason] = Field(default_factory=list)
    license_sha256: str | None = None

    def folder_root(self, folder: SourceFolder) -> Path:
        return self.root / folder.path

    def provenance(self, folder: SourceFolder) -> Provenance:
        return Provenance(
            source_id=self.entry.id,
            source_name=self.entry.name,
            license=self.entry.license,
            credit=self.entry.credit,
            repo=self.entry.repo,
            commit=self.commit,
            format=folder.format,
            logsource=folder.logsource,
        )

    @classmethod
    def read(cls, directory: Path) -> InstalledSource | None:
        """The manifest of one install directory, or None when it is missing or unreadable."""
        try:
            found = cls.model_validate_json((directory / MANIFEST).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        # The manifest may have been copied from elsewhere; the directory it sits in is the truth.
        return found.model_copy(update={"root": directory})

    @classmethod
    def history(cls, source_dir: Path) -> list[InstalledSource]:
        """Every install of one source, newest first."""
        if not source_dir.is_dir():
            return []
        found = [
            installed
            for child in source_dir.iterdir()
            if child.is_dir() and not child.name.startswith(".") and (installed := cls.read(child)) is not None
        ]
        return sorted(found, key=lambda item: item.fetched_at, reverse=True)


class RuleSpecCache(BaseModel):
    """The parsed rules of one install, written by ``gva rules update`` so ingest need not parse every file again.

    It is local data but is treated as untrusted: it is size-capped and validated by the rule models, and it
    only counts when the GVA version, cache layout, commit and folder mapping all match the install.
    """

    model_config = ConfigDict(extra="forbid")

    gva_version: str
    layout: int
    commit: str
    folders_digest: str
    # One result per folder of the source entry, in the entry's order.
    folders: list[LoadResult]

    @staticmethod
    def digest(installed: InstalledSource) -> str:
        """Changes when the user or a remote list re-maps the source's folders."""
        text = json.dumps([folder.model_dump(mode="json") for folder in installed.entry.folders], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    @staticmethod
    def path(installed: InstalledSource) -> Path:
        return installed.root / SPEC_CACHE

    @classmethod
    def for_install(cls, installed: InstalledSource, folders: list[LoadResult]) -> RuleSpecCache:
        return cls(
            gva_version=__version__, layout=SPEC_CACHE_LAYOUT, commit=installed.commit,
            folders_digest=cls.digest(installed), folders=folders,
        )  # fmt: skip

    @classmethod
    def read(cls, installed: InstalledSource) -> tuple[RuleSpecCache | None, str]:
        """The cache of an install, or (None, why it cannot be used)."""
        path = cls.path(installed)
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return None, "no cache file"
        except OSError as exc:
            return None, f"cache not readable ({type(exc).__name__})"
        if size > MAX_SPEC_CACHE_BYTES:
            return None, f"cache is larger than {size_text(MAX_SPEC_CACHE_BYTES)}"
        try:
            found = cls.model_validate_json(path.read_bytes())
        except (OSError, ValueError):
            return None, "cache is corrupt or not valid"
        if found.gva_version != __version__ or found.layout != SPEC_CACHE_LAYOUT:
            return None, f"cache was written by GVA {found.gva_version} (layout {found.layout})"
        if found.commit != installed.commit or found.folders_digest != cls.digest(installed):
            return None, "cache does not match this install"
        if len(found.folders) != len(installed.entry.folders):
            return None, "cache does not match the source's folders"
        return found, ""


class SourceUpdate(BaseModel):
    id: str
    ok: bool
    commit: str | None = None
    files_kept: int = 0
    rules_loaded: int = 0
    rules_skipped: int = 0
    message: str = ""


class UpdateReport(BaseModel):
    index_from: Literal["remote", "bundled"]
    results: list[SourceUpdate]

    @property
    def all_ok(self) -> bool:
        return all(result.ok for result in self.results)


# ---- fetching -------------------------------------------------------------------------


class _CappedReader(io.RawIOBase):
    """Passes bytes through and refuses once more than ``cap`` have come out (a gzip bomb's tell)."""

    def __init__(self, source: Any, cap: int) -> None:
        self._source = source
        self._cap = cap
        self._total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        data = self._source.read(len(buffer))
        self._total += len(data)
        if self._total > self._cap:
            raise ArchiveRefused(f"archive expands to more than {size_text(self._cap)}")
        buffer[: len(data)] = data
        return len(data)


class SourceFetcher(FeedLoader):
    """Downloads one pinned archive and unpacks the mapped folders. Built on ``FeedLoader`` for the https rules."""

    source: ClassVar[FeedSource] = FeedSource(
        name="rules",
        url="https://github.com",
        max_bytes=200_000_000,
        max_expanded_bytes=500_000_000,
        kind="json",
    )
    columns: ClassVar[dict[str, tuple[str, ...]]] = {}
    primary: ClassVar[str] = ""

    def __init__(
        self, client: httpx.AsyncClient, log: RulesLog, rules_dir: Path, limits: ExtractLimits | None = None
    ) -> None:
        super().__init__(client)
        self.log = log
        self.rules_dir = rules_dir
        self.limits = limits or ExtractLimits()

    @staticmethod
    def check_url(url: str, name: str) -> None:
        """https only (any letter case), and only the GitHub hosts. Called for the first url and every redirect hop."""
        FeedLoader.check_url(url, name)
        parsed = urlparse(url)
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (parsed.hostname or "").lower() not in ALLOWED_HOSTS or parsed.username or port not in (None, 443):
            raise IntelUnavailable(f"{name}: refusing host {parsed.hostname!r}; only GitHub hosts are allowed")

    def parse(self, payload: bytes) -> Rows:
        raise IntelUnavailable("rules: this loader unpacks archives, it does not parse feeds")

    async def download(self, url: str, *, max_bytes: int, headers: dict[str, str] | None = None, **info: Any) -> bytes:
        """One logged download: the log gets the url, size, sha256 and time, or the reason it was refused."""
        started = time.monotonic()
        try:
            data = await self.get(url, max_bytes, headers)
        except IntelUnavailable as exc:
            self.log.event(
                "fetch", f"download failed: {exc}", level="error", url=url, duration_ms=self._ms(started), **info
            )
            raise
        self.log.event(
            "fetch",
            f"downloaded {size_text(len(data))} from {urlparse(url).hostname}",
            url=url,
            bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            duration_ms=self._ms(started),
            **info,
        )
        return data

    async def resolve_head(self, entry: RuleSourceEntry) -> str:
        """The newest commit of the entry's branch, asked of the GitHub API over https."""
        owner, name = entry.owner_repo
        url = f"https://api.github.com/repos/{owner}/{name}/commits/{quote(entry.branch, safe='/')}"
        body = await self.download(
            url, max_bytes=4096, headers={"Accept": "application/vnd.github.sha"}, source=entry.id, step="resolve"
        )
        sha = body.decode("ascii", errors="replace").strip().lower()
        if not COMMIT_SHA.fullmatch(sha):
            self.log.event("fetch", f"{entry.id}: GitHub did not answer with a commit sha", level="error", url=url)
            raise IntelUnavailable(f"{entry.id}: could not resolve {entry.branch}")
        self.log.event("fetch", f"{entry.id}: {entry.branch} is at {sha[:12]}", source=entry.id, commit=sha, url=url)
        return sha

    async def fetch(self, entry: RuleSourceEntry, commit: str) -> InstalledSource:  # type: ignore[override]
        """Download ``commit`` and install its mapped folders. Any failure keeps the previous install."""
        if not COMMIT_SHA.fullmatch(commit):
            raise IntelUnavailable(f"{entry.id}: not a full commit sha")
        owner, name = entry.owner_repo
        url = f"https://codeload.github.com/{owner}/{name}/tar.gz/{commit}"
        archive = await self.download(url, max_bytes=self.limits.archive_bytes, source=entry.id, commit=commit)
        sha256 = hashlib.sha256(archive).hexdigest()
        source_dir = self.rules_dir / "sources" / entry.id
        source_dir.mkdir(parents=True, exist_ok=True)
        final = source_dir / commit
        started = time.monotonic()
        temp = Path(tempfile.mkdtemp(prefix=".tmp-", dir=source_dir))
        try:
            kept, rejected = await asyncio.to_thread(self.extract, archive, entry, temp)
            # Licence and notice files come along with every repository, so they never count as rules.
            if self._rule_files(entry, temp) == 0:
                self.log.event("extract", f"{entry.id}: the archive held no files in the mapped folders", level="error")
                raise ArchiveRefused(f"{entry.id}: no rule files found in the mapped folders at {commit[:12]}")
            licence_hash = self._licence_hash(entry, temp)
            installed = InstalledSource(
                entry=entry,
                commit=commit,
                archive_sha256=sha256,
                fetched_at=datetime.now(UTC),
                root=final,
                files_kept=kept,
                rejected=rejected,
                license_sha256=licence_hash,
            )
            (temp / MANIFEST).write_text(installed.model_dump_json(indent=2), encoding="utf-8")
            self._warn_if_changed(final, installed)
            self._swap(temp, final)
        except BaseException:
            shutil.rmtree(temp, ignore_errors=True)
            raise
        await asyncio.to_thread(self.prune, source_dir, entry.id)
        self.log.event(
            "install",
            f"{entry.id}: installed {kept} files at {commit[:12]}",
            source=entry.id,
            url=url,
            commit=commit,
            sha256=sha256,
            files=kept,
            rejected=len(rejected),
            license=entry.license,
            path=str(final),
            duration_ms=self._ms(started),
        )
        return installed

    def extract(self, archive: bytes, entry: RuleSourceEntry, dest: Path) -> tuple[int, list[SkipReason]]:
        """Unpack the mapped folders and licence files of a GitHub tar.gz into ``dest``.

        The archive is read as a stream and never trusted: a path that is absolute, climbs out with
        ``..`` refuses the whole archive; so does a backslash or control character in a name inside the
        kept folders (names elsewhere in the repository are never written, so they are just skipped), a
        link or device inside the kept folders, too many files, too many bytes, or an expansion past
        the stream cap. A single file over the size limit is skipped and listed.
        Returns the number of files kept and the skips.
        """
        started = time.monotonic()
        limits = self.limits
        kept = 0
        kept_bytes = 0
        rejected: list[SkipReason] = []
        folded: dict[str, str] = {}
        seen_members = 0
        try:
            raw = gzip.GzipFile(fileobj=io.BytesIO(archive))
            with tarfile.open(fileobj=_CappedReader(raw, limits.stream_bytes), mode="r|") as tar:
                for member in tar:
                    seen_members += 1
                    # Even a skipped member is read past, so a header claiming terabytes would spin for ages.
                    if member.size > limits.stream_bytes:
                        raise ArchiveRefused(f"a member declares {member.size} bytes, more than the stream may hold")
                    parts = self._safe_parts(member.name)
                    repo_path = "/".join(parts[1:])
                    if not self._is_kept(entry, parts):
                        continue
                    if self._has_odd_characters(member.name):
                        raise ArchiveRefused(f"unsafe path in archive: {member.name[:120]!r}")
                    if member.isdir():
                        continue
                    if not member.isreg():
                        raise ArchiveRefused(f"{repo_path}: links and devices are not allowed")
                    if member.size > limits.extracted_bytes:
                        raise ArchiveRefused(f"{repo_path}: declares {member.size} bytes")
                    if member.size > limits.file_bytes or len(parts) > MAX_PATH_DEPTH:
                        reason = "larger than one rule file may be" if member.size > limits.file_bytes else "too deep"
                        rejected.append(SkipReason(where=repo_path[:300], stage="extract", reason=reason))
                        continue
                    # A name that differs only in letter case would overwrite its twin on a case-folding disk.
                    if folded.setdefault(repo_path.casefold(), repo_path) != repo_path:
                        reason = f"differs only in letter case from {folded[repo_path.casefold()][:120]}"
                        rejected.append(SkipReason(where=repo_path[:300], stage="extract", reason=reason))
                        continue
                    kept += 1
                    kept_bytes += member.size
                    if kept > limits.files:
                        raise ArchiveRefused(f"more than {limits.files} files in one source")
                    if kept_bytes > limits.extracted_bytes:
                        raise ArchiveRefused(f"more than {size_text(limits.extracted_bytes)} to extract")
                    self._write(tar, member, dest, repo_path)
            if not seen_members:  # a real GitHub archive always holds at least its top folder
                raise tarfile.ReadError("archive has no members")
        except ArchiveRefused as exc:
            self.log.event("extract", f"{entry.id}: archive refused: {exc}", level="error", source=entry.id)
            raise
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
            problem = f"archive could not be read ({type(exc).__name__})"
            self.log.event("extract", f"{entry.id}: {problem}", level="error", source=entry.id)
            raise ArchiveRefused(f"{entry.id}: {problem}") from exc
        for skip in rejected[:LOGGED_REJECTS]:
            self.log.event(
                "extract", f"{entry.id}: skipped {skip.where}: {skip.reason}", level="warning", source=entry.id
            )
        self.log.event(
            "extract",
            f"{entry.id}: kept {kept} files ({size_text(kept_bytes)}), skipped {len(rejected)}",
            source=entry.id,
            files=kept,
            bytes=kept_bytes,
            rejected=len(rejected),
            duration_ms=self._ms(started),
        )
        return kept, rejected

    # ---- extract helpers ----

    @staticmethod
    def _safe_parts(name: str) -> list[str]:
        """The path parts of a member name, refusing anything that could land outside the destination."""
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
            raise ArchiveRefused(f"unsafe path in archive: {name[:120]!r}")
        parts = [part for part in name.split("/") if part not in ("", ".")]
        if ".." in parts:
            raise ArchiveRefused(f"unsafe path in archive: {name[:120]!r}")
        return parts

    @staticmethod
    def _has_odd_characters(name: str) -> bool:
        """A backslash, or any control character: C0, DEL and C1 (which includes the terminal escape U+009B)."""
        return "\\" in name or any(unicodedata.category(char) == "Cc" for char in name)

    @staticmethod
    def _is_kept(entry: RuleSourceEntry, parts: list[str]) -> bool:
        """Files in a mapped folder, or a licence file next to the repository root."""
        if len(parts) < 2:
            return False
        if len(parts) == 2 and LICENSE_NAME.fullmatch(parts[1]):
            return True
        repo_path = "/".join(parts[1:])
        return any(folder.wants(repo_path) for folder in entry.folders)

    @staticmethod
    def _write(tar: tarfile.TarFile, member: tarfile.TarInfo, dest: Path, repo_path: str) -> None:
        target = dest / repo_path
        if not target.resolve().is_relative_to(dest.resolve()):
            raise ArchiveRefused(f"{repo_path}: resolves outside the install folder")
        target.parent.mkdir(parents=True, exist_ok=True)
        stream = tar.extractfile(member)
        if stream is None:
            raise ArchiveRefused(f"{repo_path}: cannot be read")
        try:
            with target.open("xb") as handle:
                shutil.copyfileobj(stream, handle)
        except FileExistsError as exc:
            raise ArchiveRefused(f"{repo_path}: listed twice in the archive") from exc

    @staticmethod
    def _ms(started: float) -> int:
        return int((time.monotonic() - started) * 1000)

    # ---- install helpers ----

    @staticmethod
    def _rule_files(entry: RuleSourceEntry, root: Path) -> int:
        """How many extracted files sit in a mapped folder, which leaves out the licence files."""
        return sum(
            1
            for path in root.rglob("*")
            if path.is_file() and any(folder.wants(path.relative_to(root).as_posix()) for folder in entry.folders)
        )

    def _licence_hash(self, entry: RuleSourceEntry, root: Path) -> str | None:
        """sha256 of the licence file as downloaded; warns when it differs from the one the list was written against."""
        path = (root / entry.license_file).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            message = f"{entry.id}: no {entry.license_file} in the archive"
            self.log.event("extract", message, level="warning", source=entry.id)
            return None
        if path.stat().st_size > MAX_LICENSE_BYTES:
            message = f"{entry.id}: {entry.license_file} is larger than {size_text(MAX_LICENSE_BYTES)}, not hashed"
            self.log.event("extract", message, level="warning", source=entry.id)
            return None
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if entry.license_sha256 and digest != entry.license_sha256:
            self.log.event(
                "extract",
                f"{entry.id}: the licence file changed since the source list was written; read it before use",
                level="warning",
                source=entry.id,
                sha256=digest,
                expected=entry.license_sha256,
            )
        return digest

    def _warn_if_changed(self, final: Path, installed: InstalledSource) -> None:
        before = InstalledSource.read(final) if final.is_dir() else None
        if before and before.commit == installed.commit and before.archive_sha256 != installed.archive_sha256:
            self.log.event(
                "install",
                f"{installed.entry.id}: the same commit {installed.commit[:12]} downloaded with different bytes",
                level="warning",
                source=installed.entry.id,
                commit=installed.commit,
                sha256=installed.archive_sha256,
                previous_sha256=before.archive_sha256,
            )

    @staticmethod
    def _swap(temp: Path, final: Path) -> None:
        """Put ``temp`` in place of ``final`` so a reader sees the old folder or the new one, never half of either."""
        # A leading dot keeps a backup left by a crash from being listed as an install of the same commit.
        backup = final.with_name(".old-" + final.name)
        shutil.rmtree(backup, ignore_errors=True)
        if final.exists():
            os.replace(final, backup)
        try:
            os.replace(temp, final)
        except OSError:
            if backup.exists():
                os.replace(backup, final)
            raise
        shutil.rmtree(backup, ignore_errors=True)

    def prune(self, source_dir: Path, source_id: str) -> None:
        """Keep the newest two installs of a source; remove older ones and leftovers of failed runs."""
        cutoff = time.time() - LEFTOVER_MINUTES * 60
        for leftover in [*source_dir.glob(".tmp-*"), *source_dir.glob(".old-*")]:
            # A younger folder may be the live work of another ``gva rules update`` running now.
            with suppress(OSError):
                if leftover.stat().st_mtime < cutoff:
                    shutil.rmtree(leftover, ignore_errors=True)
        for old in InstalledSource.history(source_dir)[KEEP_INSTALLS:]:
            shutil.rmtree(old.root, ignore_errors=True)
            message = f"{source_id}: removed old install {old.commit[:12]}"
            self.log.event("install", message, source=source_id, commit=old.commit)


# ---- the manager ----------------------------------------------------------------------


class SourceManager:
    """Everything about sources: the list, what is switched on, what is installed, and updating it."""

    def __init__(self, settings: Settings, log: RulesLog, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self.log = log
        self.client = client
        self.rules_dir = settings.rules.dir(settings)
        # The list the last ``load_index`` produced, so credits and add-source see the same sources ``update`` used.
        self._last_index: SourceIndex | None = None

    @property
    def state_path(self) -> Path:
        return self.rules_dir / "state.toml"

    @property
    def user_sources_path(self) -> Path:
        return self.rules_dir / "user_sources.json"

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[SourceFetcher]:
        client = self.client or httpx.AsyncClient(timeout=60, headers={"User-Agent": "gva-rules"})
        try:
            yield SourceFetcher(client, self.log, self.rules_dir)
        finally:
            if self.client is None:
                await client.aclose()

    # ---- the list ----

    async def load_index(self, offline: bool = False) -> tuple[SourceIndex, Literal["remote", "bundled"]]:
        """The source list from ``sources_url``, or the bundled one when offline or when the remote one fails."""
        remote: SourceIndex | None = None
        url = self.settings.rules.sources_url
        if offline:
            self.log.event("index", "offline: using the bundled source list")
        else:
            try:
                async with self._session() as fetcher:
                    body = await fetcher.download(url, max_bytes=MAX_INDEX_BYTES, step="index")
                remote = SourceIndex.parse(body.decode("utf-8", errors="strict"), url)
            except IntelUnavailable as exc:
                message = f"could not fetch the source list, using the bundled one: {exc}"
                self.log.event("index", message, level="warning", url=url)
            except (ConfigError, UnicodeDecodeError) as exc:
                message = f"the remote source list is not usable, using the bundled one: {exc}"
                self.log.event("index", message, level="error", url=url)
        bundled = SourceIndex.bundled()
        origin: Literal["remote", "bundled"] = "remote" if remote else "bundled"
        if remote:
            trusted = self._trust_remote(bundled, remote)
            self._cache_remote_only(trusted, bundled)
        else:
            trusted = self._listed()
        index = self.with_user_sources(trusted)
        self.log.event("index", f"source list from {origin}: {len(index.sources)} sources", count=len(index.sources))
        self._last_index = index
        return index, origin

    def with_user_sources(self, base: SourceIndex | None = None) -> SourceIndex:
        """``base`` (the listed sources by default) plus the user's own sources. Needs no network."""
        base = base or self._listed()
        known = {entry.id for entry in base.sources}
        extra: list[RuleSourceEntry] = []
        for entry in self._user_entries():
            if entry.id in known:
                message = f"your source '{entry.id}' clashes with a listed one and was ignored"
                self.log.event("index", message, level="error")
                continue
            known.add(entry.id)
            extra.append(entry)
        return SourceIndex(version=1, sources=[*base.sources, *extra])

    @property
    def remote_cache_path(self) -> Path:
        return self.rules_dir / "remote_sources.json"

    def _listed(self) -> SourceIndex:
        """The bundled list plus the sources the last remote list offered, so they can be enabled and used offline."""
        bundled = SourceIndex.bundled()
        known = {entry.id for entry in bundled.sources}
        try:
            stored = json.loads(self.remote_cache_path.read_text(encoding="utf-8")).get("sources", [])
            if not isinstance(stored, list):
                raise ValueError("sources must be a list")
        except FileNotFoundError:
            return bundled
        except (OSError, ValueError, AttributeError) as exc:
            self.log.event("index", f"ignoring unreadable {self.remote_cache_path.name}: {exc}", level="warning")
            return bundled
        extra: list[RuleSourceEntry] = []
        for n, item in enumerate(stored, 1):
            try:
                entry = RuleSourceEntry.from_data(item, f"{self.remote_cache_path.name} #{n}")
            except ConfigError as exc:
                self.log.event("index", f"cached source refused: {exc}", level="error")
                continue
            if entry.id not in known:
                known.add(entry.id)
                # Whatever the file says, a cached source is never on unless the user switched it on.
                extra.append(entry.model_copy(update={"enabled_by_default": False}))
        return SourceIndex(version=1, sources=[*bundled.sources, *extra])

    def _cache_remote_only(self, trusted: SourceIndex, bundled: SourceIndex) -> None:
        """Keep the sources only the remote list knows, for ``_listed``. A failed write only costs the offline view."""
        shipped = {entry.id for entry in bundled.sources}
        only = [json.loads(entry.model_dump_json()) for entry in trusted.sources if entry.id not in shipped]
        try:
            self._write_atomic(self.remote_cache_path, json.dumps({"sources": only}, indent=2))
        except OSError as exc:
            self.log.event("index", f"could not keep the remote source list: {exc}", level="warning")

    def _trust_remote(self, bundled: SourceIndex, remote: SourceIndex) -> SourceIndex:
        """The bundled list with what a remote list may change laid over it.

        The remote list can move a known source to a new ``ref`` and change its ``folders``. Everything
        else (repository, licence, credit, whether it is on by default) stays as shipped, so a push to
        the list cannot switch on Elastic or Wazuh, repoint a source or add one that downloads by itself.
        A source only the remote list knows is shown but stays off until the user enables it.
        """
        shipped = {entry.id: entry for entry in bundled.sources}
        mine = {entry.id for entry in self._user_entries()}
        merged: list[RuleSourceEntry] = []
        for entry in bundled.sources:
            offered = next((item for item in remote.sources if item.id == entry.id), None)
            if offered is None:
                merged.append(entry)
                continue
            for field in sorted(RuleSourceEntry.model_fields.keys() - REMOTE_MAY_CHANGE):
                if getattr(offered, field) != getattr(entry, field):
                    message = f"the remote source list tried to change '{field}' of '{entry.id}' and was not allowed to"
                    self.log.event("index", message, level="warning", source=entry.id, field=field)
            merged.append(entry.model_copy(update={name: getattr(offered, name) for name in REMOTE_MAY_CHANGE}))
        for offered in remote.sources:
            if offered.id in shipped:
                continue
            if offered.id in mine or any(item.id == offered.id for item in merged):
                message = f"the remote source list offered '{offered.id}', which is already taken, and was ignored"
                self.log.event("index", message, level="warning", source=offered.id)
                continue
            message = f"new source available, run `gva rules source enable {offered.id}`"
            self.log.event("index", message, source=offered.id, url=offered.repo)
            merged.append(offered.model_copy(update={"enabled_by_default": False}))
        return SourceIndex(version=1, sources=merged)

    def _user_entries(self) -> list[RuleSourceEntry]:
        """Sources from settings and from ``gva rules add-source``; bad ones are logged and left out."""
        raw = [(f"settings source #{n}", item) for n, item in enumerate(self.settings.rules.sources, 1)]
        try:
            raw.extend(self._stored_raw())
        except ConfigError as exc:
            self.log.event("index", str(exc), level="error")
        found: list[RuleSourceEntry] = []
        for where, item in raw:
            try:
                found.append(RuleSourceEntry.from_data(item, where))
            except ConfigError as exc:
                self.log.event("index", f"source refused: {exc}", level="error")
        return found

    def add_user_source(self, entry: RuleSourceEntry) -> None:
        stored = self._stored_user_sources()
        listed = (self._last_index or SourceIndex.bundled()).sources
        taken = {item.id for item in [*listed, *self._user_entries()]}
        if entry.id in taken:
            raise ConfigError(f"a source called '{entry.id}' already exists")
        self._save_user_sources([*stored, entry])
        self.log.event("index", f"added your source '{entry.id}' ({entry.repo})", source=entry.id, url=entry.repo)

    async def resolve(self, entry: RuleSourceEntry) -> str:
        """The newest commit of the entry's branch (asked over https), for sources added by branch name."""
        async with self._session() as fetcher:
            return await fetcher.resolve_head(entry)

    def remove_user_source(self, source_id: str) -> None:
        stored = self._stored_user_sources()
        left = [item for item in stored if item.id != source_id]
        if len(left) == len(stored):
            raise ConfigError(f"no source of yours is called '{source_id}'")
        self._save_user_sources(left)
        self.log.event("index", f"removed your source '{source_id}'", source=source_id)

    def _stored_raw(self) -> list[tuple[str, Any]]:
        """The sources saved by ``add-source``, as loose data labelled with where each one came from."""
        name = self.user_sources_path.name
        try:
            stored = json.loads(self.user_sources_path.read_text(encoding="utf-8")).get("sources", [])
        except FileNotFoundError:
            return []
        except (OSError, ValueError, AttributeError) as exc:
            raise ConfigError(f"could not read {name}: {exc}") from exc
        if not isinstance(stored, list):
            raise ConfigError(f"could not read {name}: sources must be a list")
        return [(f"{name} #{n}", item) for n, item in enumerate(stored, 1)]

    def _stored_user_sources(self) -> list[RuleSourceEntry]:
        return [RuleSourceEntry.from_data(item, where) for where, item in self._stored_raw()]

    def _save_user_sources(self, entries: list[RuleSourceEntry]) -> None:
        payload = {"sources": [json.loads(entry.model_dump_json()) for entry in entries]}
        self._write_atomic(self.user_sources_path, json.dumps(payload, indent=2))

    # ---- switching on and off ----

    def _read_state(self) -> dict[str, list[str]]:
        try:
            data = tomllib.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"enabled": [], "disabled": []}
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            self.log.event("index", f"ignoring unreadable {self.state_path.name}: {exc}", level="warning")
            return {"enabled": [], "disabled": []}
        state: dict[str, list[str]] = {}
        for key in ("enabled", "disabled"):
            listed = data.get(key)
            state[key] = [item for item in listed if isinstance(item, str)] if isinstance(listed, list) else []
        return state

    def enabled_ids(self, index: SourceIndex) -> list[str]:
        """Source ids that are on: the list's defaults, then settings, then what ``gva rules enable/disable`` saved."""
        rules = self.settings.rules
        state = self._read_state()
        on = {entry.id for entry in index.sources if entry.enabled_by_default}
        on |= set(rules.enabled_sources)
        on -= set(rules.disabled_sources)
        on |= set(state["enabled"])
        on -= set(state["disabled"])
        return [entry.id for entry in index.sources if entry.id in on]

    def set_enabled(self, source_id: str, on: bool) -> None:
        if not SOURCE_ID.fullmatch(source_id):
            raise ConfigError(f"'{source_id[:40]}' is not a valid source id")
        state = self._read_state()
        for key in ("enabled", "disabled"):
            state[key] = [item for item in state[key] if item != source_id]
        state["enabled" if on else "disabled"].append(source_id)
        text = "".join(f"{key} = {json.dumps(sorted(set(state[key])))}\n" for key in ("enabled", "disabled"))
        self._write_atomic(self.state_path, text)
        self.log.event("index", f"source '{source_id}' switched {'on' if on else 'off'}", source=source_id)

    @staticmethod
    def _write_atomic(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=path.suffix)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                out.write(text)
            os.replace(name, path)
        except BaseException:
            with suppress(OSError):
                os.unlink(name)
            raise

    # ---- installs ----

    def installed(self) -> list[InstalledSource]:
        """The newest install of every source that has one."""
        base = self.rules_dir / "sources"
        if not base.is_dir():
            return []
        histories = [InstalledSource.history(child) for child in sorted(base.iterdir()) if child.is_dir()]
        return [history[0] for history in histories if history]

    def credits(self) -> list[dict[str, str]]:
        """Who wrote the rules: every known source with its licence, plus the commit when it is installed."""
        installed = {item.entry.id: item for item in self.installed()}
        listed = (self._last_index or SourceIndex.bundled()).sources
        known = {entry.id for entry in listed}
        entries = [*listed, *(entry for entry in self._user_entries() if entry.id not in known)]
        rows: list[dict[str, str]] = []
        for entry in entries:
            here = installed.get(entry.id)
            rows.append(
                {
                    "id": entry.id,
                    "name": entry.name,
                    "credit": entry.credit,
                    "license": entry.license,
                    "license_url": entry.license_url,
                    "repo": entry.repo,
                    "homepage": entry.homepage,
                    "commit": here.commit if here else "",
                }
            )
        return rows

    async def update(self, ids: list[str] | None = None, latest: bool = False, offline: bool = False) -> UpdateReport:
        """Fetch (or, offline, just re-index) the chosen sources, or every enabled one. Each succeeds or fails alone."""
        index, origin = await self.load_index(offline)
        by_id = {entry.id: entry for entry in index.sources}
        wanted = ids or self.enabled_ids(index)
        results: list[SourceUpdate] = []
        async with self._session() as fetcher:
            for source_id in wanted:
                entry = by_id.get(source_id)
                if entry is None:
                    self.log.event("install", f"unknown source '{source_id[:40]}'", level="error")
                    results.append(SourceUpdate(id=source_id, ok=False, message="no such source"))
                    continue
                results.append(await self._update_one(fetcher, entry, latest, offline))
        report = UpdateReport(index_from=origin, results=results)
        done = sum(1 for result in results if result.ok)
        message = f"updated {done} of {len(results)} sources"
        self.log.event("install", message, ok=done, total=len(results), offline=offline)
        return report

    async def _update_one(
        self, fetcher: SourceFetcher, entry: RuleSourceEntry, latest: bool, offline: bool
    ) -> SourceUpdate:
        try:
            if offline:
                installed = next((item for item in self.installed() if item.entry.id == entry.id), None)
                if installed is None:
                    raise IntelUnavailable(f"{entry.id}: not installed, and offline mode cannot download it")
                self.log.event("install", f"{entry.id}: offline, re-indexing {installed.commit[:12]}", source=entry.id)
            else:
                commit = await fetcher.resolve_head(entry) if latest else entry.ref
                held = next((item for item in self.installed() if item.entry.id == entry.id), None)
                if held is not None and held.commit == commit and held.entry == entry and held.root.is_dir():
                    # Same commit, same folder mapping, files still there: nothing to download.
                    self.log.event(
                        "install", f"{entry.id}: already at {commit[:12]}, nothing to download", source=entry.id
                    )
                    await asyncio.to_thread(fetcher.prune, held.root.parent, entry.id)
                    return SourceUpdate(
                        id=entry.id,
                        ok=True,
                        commit=commit,
                        files_kept=held.files_kept,
                        message=f"already up to date at {commit[:12]}, nothing downloaded",
                    )
                installed = await fetcher.fetch(entry, commit)
            loaded, skipped = await asyncio.to_thread(self._index, installed)
            if rolled_back := self._emptied(entry, installed, loaded, offline):
                return SourceUpdate(id=entry.id, ok=False, message=rolled_back)
            self._record_snapshot(installed, loaded, skipped)
        except (IntelUnavailable, ConfigError, OSError) as exc:
            message = f"{entry.id}: update failed, keeping what was installed: {exc}"
            self.log.event("install", message, level="error", source=entry.id)
            return SourceUpdate(id=entry.id, ok=False, message=str(exc))
        return SourceUpdate(
            id=entry.id,
            ok=True,
            commit=installed.commit,
            files_kept=installed.files_kept,
            rules_loaded=loaded,
            rules_skipped=skipped,
            message=f"{loaded} rules ready, {skipped} skipped",
        )

    def _emptied(self, entry: RuleSourceEntry, installed: InstalledSource, loaded: int, offline: bool) -> str:
        """Roll back a new install that loads no rules when the copy before it did; returns the message, or ''."""
        if loaded or offline:
            return ""
        history = InstalledSource.history(self.rules_dir / "sources" / entry.id)
        before = [item for item in history if item.commit != installed.commit]
        if not before or not any(self._index(item)[0] for item in before):
            return ""
        shutil.rmtree(installed.root)
        message = (
            f"{installed.commit[:12]} loads no rules, though the previous install did; "
            f"rolled back to {before[0].commit[:12]}"
        )
        self.log.event("install", f"{entry.id}: {message}", level="error", source=entry.id)
        return message

    def _index(self, installed: InstalledSource) -> tuple[int, int]:
        """Read every installed rule once to count what loads and what is skipped (and why), and log it."""
        started = time.monotonic()
        registry = LoaderRegistry()
        loaded = skipped = 0
        source_id = installed.entry.id
        results: list[LoadResult] = []
        for folder in installed.entry.folders:
            result = registry.load_dir(
                installed.folder_root(folder),
                installed.provenance(folder),
                folder.format,
                folder.include,
                folder.exclude,
            )
            results.append(result)
            loaded += len(result.rules)
            skipped += len(result.skipped)
            for skip in result.skipped[:LOGGED_REJECTS]:
                message = f"{source_id}: skipped {skip.where}: {skip.reason}"
                self.log.event("index", message, level="debug", source=source_id, stage=skip.stage)
        self.log.event(
            "index",
            f"{source_id}: {loaded} rules loaded, {skipped} skipped",
            source=source_id,
            commit=installed.commit,
            rules=loaded,
            skipped=skipped,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        self._save_specs(installed, results)
        return loaded, skipped

    def _save_specs(self, installed: InstalledSource, results: list[LoadResult]) -> None:
        """Keep the parsed rules next to the install, so the next ingest reads one file instead of thousands."""
        source_id = installed.entry.id
        try:
            text = RuleSpecCache.for_install(installed, results).model_dump_json()
            self._write_atomic(RuleSpecCache.path(installed), text)
        except (OSError, ValueError, TypeError) as exc:
            message = f"{source_id}: could not save the parsed rules, ingest will parse the files: {exc}"
            self.log.event("index", message[:300], level="warning", source=source_id)
            return
        self.log.event("index", f"{source_id}: parsed rules saved", level="debug", source=source_id, bytes=len(text))

    def cached_specs(self, installed: InstalledSource) -> list[LoadResult]:
        """The saved parse of an install, one result per folder; empty (and logged) when the files must be parsed."""
        found, why = RuleSpecCache.read(installed)
        if found is None:
            message = f"{installed.entry.id}: {why}; parsing the rule files (update saves them)"
            level = "info" if why == "no cache file" else "warning"
            self.log.event("load", message[:300], level=level, source=installed.entry.id)
            return []
        return found.folders

    def _record_snapshot(self, installed: InstalledSource, loaded: int, skipped: int) -> None:
        """Note the install as ``rules:<id>`` in the intel database, next to the feed snapshots."""
        name = f"rules:{installed.entry.id}"
        snap = Snapshot(
            source=name,
            fetched_at=installed.fetched_at,
            sha256=installed.archive_sha256,
            records=loaded,
            url=f"{installed.entry.repo}/tree/{installed.commit}",
            skipped=skipped,
        )
        try:
            store = IntelStore.open(self.settings.intel_db)
            try:
                with store.transaction():
                    store.record_snapshot(name, snap)
                    # The ``_fetched`` stamp feeds the intel age warning; rules are not an intel feed, so drop it.
                    store.conn.execute("DELETE FROM meta WHERE key = ?", (name + FETCHED_SUFFIX,))
            finally:
                store.close()
        except (IntelUnavailable, OSError, sqlite3.Error) as exc:
            self.log.event("install", f"{installed.entry.id}: could not record the snapshot: {exc}", level="warning")
