"""Where logs come from: a local folder or a cloud bucket, always read-only.

``source_for`` picks the source from the URI scheme: a plain path or ``file://`` gives
``LocalFolderSource``, ``s3://`` gives ``S3Source``, ``gs://`` gives ``GCSSource`` and
``az://account/container/prefix`` gives ``AzureBlobSource``. Cloud sources can only list and
read objects; every write call is refused before it leaves the process. Credentials come from
each cloud's own SDK chain and are never written anywhere.

Owned by workstream ``w8-ingest``. ``ObjectRef`` and the ``LogSource`` contract are fixed here.
"""

from __future__ import annotations

import asyncio
import builtins
import getpass
import importlib
import os
import stat
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from types import ModuleType
from typing import TYPE_CHECKING, Any, ClassVar, TypeVar, cast
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from gva.errors import ConfigError, GVAError, ToolUnavailable

if TYPE_CHECKING:
    from gva.settings import Settings

CHUNK_SIZE = 64 * 1024
T = TypeVar("T")
# Why a listing passed over an object, as counted in ``LogSource.skipped``.
SKIP_OLDER = "last modified before the time window"
SKIP_OWN_DATA = "GVA's own data folder (its event stores)"
SKIP_KEY_DATE = "date in the object key outside the time window"

# Asks the user for input: (message, secret) -> answer. ``RunContext.prompt`` has this shape.
Prompt = Callable[[str, bool], str]


class ObjectRef(BaseModel):
    """One object (file or blob) a source can read.

    ``uri`` is the full address (``s3://bucket/key``); ``key`` is the path inside the source,
    used as the state cursor. ``size`` is in bytes before decompression.
    """

    model_config = ConfigDict(frozen=True)

    uri: str
    key: str
    size: int | None = Field(default=None, ge=0)
    modified: datetime | None = None
    etag: str | None = None


class SourceOptions(BaseModel):
    """Options shared by every source. Cloud-only options are ignored by the local source.

    ``mfa_token`` is a one-time code, held as ``SecretStr`` so it never shows up in logs or
    reprs. ``max_list`` caps how many objects one listing may yield.
    """

    model_config = ConfigDict(extra="forbid")

    profile: str | None = None
    region: str | None = None
    role_arn: str | None = None
    mfa_serial: str | None = None
    mfa_token: SecretStr | None = None
    external_id: str | None = None
    follow_symlinks: bool = False
    max_list: int = Field(default=100_000, ge=1)


class LogSource(ABC):
    """A read-only place to list and stream log objects from.

    ``list`` and ``open`` are async generators: implement them as ``async def ...: yield``.
    ``warnings`` collects problems that did not stop the listing (unreadable folders, skipped
    symlinks); it never holds log content or secrets. ``skipped`` counts objects the listing
    passed over, by reason (``SKIP_OLDER``), and ``folders_pruned`` the date folders the
    planner never listed because they lie outside the window; both feed the run's coverage.
    """

    # What a read can fail with mid-stream; cloud sources add their SDK's error types.
    READ_ERRORS: ClassVar[tuple[type[Exception], ...]] = (GVAError, OSError, ValueError, RuntimeError)

    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.skipped: Counter[str] = Counter()
        self.folders_pruned = 0

    @abstractmethod
    def describe(self) -> str:
        """A short human description, for example ``"s3://trail-bucket/AWSLogs/ (profile prod-audit)"``."""

    @abstractmethod
    def identity(self) -> str:
        """Who the source is reading as (``GetCallerIdentity`` ARN, service account, local user)."""

    @abstractmethod
    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        """Yield objects modified after ``since`` and sorted after ``cursor`` (the last key read)."""
        nothing: tuple[ObjectRef, ...] = ()
        for ref in nothing:  # an empty async generator, the same kind of method the sources define
            yield ref

    @abstractmethod
    async def open(self, ref: ObjectRef) -> AsyncGenerator[bytes, None]:
        """Yield the object's raw bytes in chunks. Decompression and size caps happen downstream.

        An async generator, so the reader can close it (and its connection) when it stops early.
        """
        nothing: tuple[bytes, ...] = ()
        for chunk in nothing:  # an empty async generator, the same kind of method the sources define
            yield chunk

    @staticmethod
    async def iterate_blocking(items: Iterable[T]) -> AsyncIterator[T]:
        """Walk a blocking SDK iterator (pages, blobs, body chunks) without blocking the event loop."""
        iterator = iter(items)
        done = object()
        while (item := await asyncio.to_thread(next, iterator, done)) is not done:
            yield cast(T, item)

    async def preflight(self) -> str:
        """Check the credentials before any read and return the identity to show the user.

        Cloud sources override this to call ``GetCallerIdentity`` or its equivalent.
        """
        return self.identity()

    @abstractmethod
    async def list_children(self, prefix: str) -> builtins.list[str]:
        """Child "folders" directly under ``prefix`` (each ending in ``/``), for partition planning."""


class LocalFolderSource(LogSource):
    """Reads log files from a folder (or a single file) on this machine.

    Only regular files are listed: FIFOs, sockets and devices are skipped because reading them
    can block forever. Symlinks are skipped unless ``follow_symlinks`` is set; when followed,
    each real directory is visited once (so loops end) and nothing outside the root is read.
    Folders in ``exclude`` (GVA's own data folder, which holds the store being written) are
    never walked.
    """

    def __init__(self, root: Path, options: SourceOptions | None = None, exclude: Iterable[Path] = ()) -> None:
        super().__init__()
        self.options = options or SourceOptions()
        if not root.exists():
            raise ConfigError(f"log folder not found: {root}")
        self.root = root
        self._root_real = root.resolve()
        self._excluded = {path.resolve() for path in exclude}

    def describe(self) -> str:
        follow = ", following symlinks" if self.options.follow_symlinks else ""
        return f"local folder {self.root}{follow}"

    def identity(self) -> str:
        try:
            user = getpass.getuser()
        except (OSError, KeyError):
            user = "unknown"
        uid = os.getuid() if hasattr(os, "getuid") else -1
        return f"local user {user} (uid {uid})"

    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        entries = await asyncio.to_thread(self._walk)
        yielded = 0
        for key, path, info in sorted(entries, key=lambda item: item[0]):
            if cursor is not None and key <= cursor:
                continue
            modified = datetime.fromtimestamp(info.st_mtime, UTC)
            if since is not None and modified < since:
                self.skipped[SKIP_OLDER] += 1
                continue
            if yielded >= self.options.max_list:
                self.warnings.append(f"stopped listing at max_list={self.options.max_list} objects")
                return
            yielded += 1
            yield ObjectRef(uri=path.absolute().as_uri(), key=key, size=info.st_size, modified=modified)

    async def open(self, ref: ObjectRef) -> AsyncGenerator[bytes, None]:
        path = self._path_for(ref.key)
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        if not self.options.follow_symlinks:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = await asyncio.to_thread(os.open, path, flags)
        try:
            # The file may have been swapped for a FIFO or device since it was listed.
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(f"{ref.key} is no longer a regular file")
            os.set_blocking(fd, True)
            while chunk := await asyncio.to_thread(os.read, fd, CHUNK_SIZE):
                yield chunk
        finally:
            os.close(fd)

    async def list_children(self, prefix: str) -> builtins.list[str]:
        directory = self._path_for(prefix.rstrip("/")) if prefix.strip("/") else self.root
        try:
            names = await asyncio.to_thread(os.listdir, directory)
        except OSError:
            return []
        children = []
        for name in sorted(names):
            child = directory / name
            if child.is_dir() and (self.options.follow_symlinks or not child.is_symlink()):
                children.append(f"{prefix}{name}/")
        return children

    def _path_for(self, key: str) -> Path:
        """Map a key back to a path, refusing anything that would leave the root."""
        if self.root.is_file():
            if key != self.root.name:
                raise ConfigError(f"unknown object key: {key!r}")
            return self.root
        pure = PurePosixPath(key)
        if pure.is_absolute() or ".." in pure.parts:
            raise ConfigError(f"object key escapes the log folder: {key!r}")
        path = self.root.joinpath(*pure.parts)
        if not path.resolve().is_relative_to(self._root_real):
            raise ConfigError(f"object key escapes the log folder: {key!r}")
        return path

    def _walk(self) -> builtins.list[tuple[str, Path, os.stat_result]]:
        """Collect (key, path, stat) for every regular file, loop-safe and root-bound."""
        if self.root.is_file():
            return [(self.root.name, self.root, self.root.stat())]
        found: list[tuple[str, Path, os.stat_result]] = []
        visited: set[tuple[int, int]] = set()
        # Real directories are walked before symlinked ones, so a file reachable both ways
        # keeps its real path as the key.
        stack: list[tuple[Path, str]] = [(self.root, "")]
        linked: list[tuple[Path, str]] = []
        budget = self.options.max_list * 10
        while stack or linked:
            directory, prefix = stack.pop() if stack else linked.pop(0)
            try:
                info = directory.stat()
                entries = sorted(os.scandir(directory), key=lambda entry: entry.name, reverse=True)
            except OSError as exc:
                self.warnings.append(f"cannot read folder {prefix or '.'}: {exc.strerror or exc}")
                continue
            if (info.st_dev, info.st_ino) in visited:
                continue
            visited.add((info.st_dev, info.st_ino))
            if self._excluded and directory.resolve() in self._excluded:
                self.skipped[SKIP_OWN_DATA] += 1
                continue
            for entry in entries:
                budget -= 1
                if budget < 0:
                    self.warnings.append("stopped walking: too many entries for max_list")
                    return found
                key = f"{prefix}{entry.name}"
                is_link = entry.is_symlink()
                if is_link and not self._symlink_allowed(entry, key):
                    continue
                try:
                    entry_info = os.stat(entry.path)
                except OSError as exc:
                    self.warnings.append(f"cannot read {key}: {exc.strerror or exc}")
                    continue
                if stat.S_ISDIR(entry_info.st_mode):
                    (linked if is_link else stack).append((Path(entry.path), f"{key}/"))
                elif stat.S_ISREG(entry_info.st_mode):
                    found.append((key, Path(entry.path), entry_info))
                else:
                    self.warnings.append(f"skipped {key}: not a regular file")
        return found

    def _symlink_allowed(self, entry: os.DirEntry[str], key: str) -> bool:
        if not self.options.follow_symlinks:
            self.warnings.append(f"skipped symlink {key} (use follow_symlinks to read it)")
            return False
        try:
            target = Path(entry.path).resolve(strict=True)
        except (OSError, RuntimeError):
            self.warnings.append(f"skipped broken symlink {key}")
            return False
        if not target.is_relative_to(self._root_real):
            self.warnings.append(f"skipped symlink {key}: it points outside the log folder")
            return False
        return True


# Scheme -> (module, extra, SDK modules whose absence means "install the extra").
_CLOUD_SCHEMES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "s3": ("gva.ingest.aws", "aws", ("boto3", "botocore")),
    "gs": ("gva.ingest.gcp", "gcp", ("google",)),
    "az": ("gva.ingest.azure", "azure", ("azure",)),
}


def _load_cloud_module(scheme: str) -> ModuleType:
    module_name, extra, sdk_roots = _CLOUD_SCHEMES[scheme]
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        missing = (exc.name or "").split(".", maxsplit=1)[0]
        if missing not in sdk_roots:
            raise
        raise ToolUnavailable(
            f"{scheme}:// sources need the {extra} SDK, which is not installed",
            install_hint=f"pip install 'gva-analyzer[{extra}]'",
        ) from exc


def source_for(
    uri: str,
    settings: Settings,
    *,
    prompt: Prompt | None = None,
    static_keys: tuple[SecretStr, SecretStr] | None = None,
    **opts: Any,
) -> LogSource:
    """Build the right source for ``uri``.

    ``opts`` carries source options such as ``profile``, ``region``, ``mfa_token`` or
    ``follow_symlinks``. An unknown scheme raises ``ConfigError``; a missing cloud SDK raises
    ``ToolUnavailable`` with the ``aws``/``gcp``/``azure`` extra as the install hint.
    ``prompt`` asks for an MFA code when one is needed; ``static_keys`` is an access key pair
    typed into a masked prompt (never taken from the command line).
    """
    text = uri.strip()
    if not text:
        raise ConfigError("the source URI is empty")
    try:
        options = SourceOptions(**opts)
    except ValidationError as exc:
        raise ConfigError(f"invalid source options: {exc.errors(include_url=False, include_input=False)}") from exc
    scheme = urlsplit(text).scheme.lower()
    own = (Path(settings.data_dir),)  # never read GVA's own stores back in
    if scheme == "" or len(scheme) == 1:  # a plain path, or a Windows drive letter
        return LocalFolderSource(Path(text), options, exclude=own)
    if scheme == "file":
        return LocalFolderSource(Path(unquote(urlsplit(text).path)), options, exclude=own)
    if scheme in _CLOUD_SCHEMES:
        module = _load_cloud_module(scheme)
        factory: Callable[..., LogSource] = module.from_uri
        if scheme == "s3":  # only AWS can ask for an MFA code
            return factory(text, options, prompt=prompt, static_keys=static_keys)
        return factory(text, options, static_keys=static_keys)
    raise ConfigError(f"unsupported source scheme {scheme!r}: use a path, file://, s3://, gs:// or az://")
