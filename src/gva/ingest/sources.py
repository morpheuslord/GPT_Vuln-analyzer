"""Where logs come from: a local folder or a cloud bucket, always read-only.

``source_for`` picks the source from the URI scheme: a plain path or ``file://`` gives
``LocalFolderSource``, ``s3://`` gives ``S3Source``, ``gs://`` gives ``GCSSource`` and
``az://account/container/prefix`` gives ``AzureBlobSource``. Cloud sources can only list and
read objects; every write call is refused before it leaves the process. Credentials come from
each cloud's own SDK chain and are never written anywhere.

Owned by workstream ``w8-ingest``. ``ObjectRef`` and the ``LogSource`` contract are fixed here.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from datetime import datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

if TYPE_CHECKING:
    from gva.settings import Settings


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


class LogSource(ABC):
    """A read-only place to list and stream log objects from.

    ``list`` and ``open`` are async generators: implement them as ``async def ...: yield``.
    """

    @abstractmethod
    def describe(self) -> str:
        """A short human description, for example ``"s3://trail-bucket/AWSLogs/ (profile prod-audit)"``."""

    @abstractmethod
    def identity(self) -> str:
        """Who the source is reading as (``GetCallerIdentity`` ARN, service account, local user)."""

    @abstractmethod
    def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        """Yield objects modified after ``since`` and sorted after ``cursor`` (the last key read)."""

    @abstractmethod
    def open(self, ref: ObjectRef) -> AsyncIterator[bytes]:
        """Yield the object's raw bytes in chunks. Decompression and size caps happen downstream."""


def source_for(uri: str, settings: Settings, **opts: Any) -> LogSource:
    """Build the right source for ``uri``.

    ``opts`` carries source options such as ``profile``, ``region``, ``mfa_token`` or
    ``follow_symlinks``. An unknown scheme raises ``ConfigError``; a missing cloud SDK raises
    ``ToolUnavailable`` with the ``aws``/``gcp``/``azure`` extra as the install hint.
    """
    raise NotImplementedError("w8-ingest")
