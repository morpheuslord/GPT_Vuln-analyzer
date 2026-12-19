"""Read Cloud Audit, VPC Flow and other exported logs from Google Cloud Storage, read-only.

Credentials come from Application Default Credentials only (``GOOGLE_APPLICATION_CREDENTIALS``,
``gcloud auth application-default login``, or the attached service account), requested with
the ``devstorage.read_only`` scope. On top of that, the HTTP session the storage client uses is
wrapped so that any method other than GET or HEAD is refused before it is sent.
"""

from __future__ import annotations

import asyncio
import builtins
import re
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import datetime
from typing import Any, ClassVar, NoReturn

import google.auth
from google.api_core import exceptions as api_errors
from google.auth.exceptions import DefaultCredentialsError, GoogleAuthError
from google.auth.transport.requests import AuthorizedSession
from google.cloud import storage  # type: ignore[import-untyped]
from pydantic import SecretStr

from gva.errors import ConfigError, GVAError
from gva.ingest.guard import ReadOnlyGuard
from gva.ingest.planner import KeyPlanner
from gva.ingest.sources import SKIP_OLDER, LogSource, ObjectRef, SourceOptions

READ_ONLY_SCOPE = "https://www.googleapis.com/auth/devstorage.read_only"
RANGE_SIZE = 4 * 1024 * 1024
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")


class ReadOnlyAuthorizedSession(AuthorizedSession):
    """The storage client's HTTP session, refusing every method except GET and HEAD.

    Token refreshes use a separate request object, so only storage API calls pass through here.
    """

    def __init__(self, credentials: Any, guard: ReadOnlyGuard) -> None:
        super().__init__(credentials)  # type: ignore[no-untyped-call]  # google-auth leaves this unannotated
        self.guard = guard

    def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> Any:
        # requests allows bytes for both; decode them so the guard reads "GET", not "b'GET'".
        method_text = method.decode() if isinstance(method, bytes) else method
        url_text = url.decode() if isinstance(url, bytes) else url
        self.guard.check_http(method_text, url_text)
        return super().request(method, url, *args, **kwargs)  # type: ignore[no-untyped-call]  # unannotated too


class GCSSource(LogSource):
    """Lists and streams objects under ``gs://bucket/prefix``."""

    READ_ERRORS: ClassVar[tuple[type[Exception], ...]] = (
        *LogSource.READ_ERRORS,
        GoogleAuthError,
        api_errors.GoogleAPIError,
    )

    def __init__(
        self,
        bucket: str,
        prefix: str,
        options: SourceOptions,
        *,
        client: Any = None,
        guard: ReadOnlyGuard | None = None,
    ) -> None:
        super().__init__()
        self.bucket = bucket
        self.prefix = prefix
        self.options = options
        self.guard = guard or ReadOnlyGuard()
        self._client = client
        self._identity: str | None = None
        self.planner = KeyPlanner()

    def describe(self) -> str:
        return f"gs://{self.bucket}/{self.prefix} (application default credentials)"

    def identity(self) -> str:
        return self._identity or "not checked yet"

    async def preflight(self) -> str:
        """Load ADC, build the guarded client and list one object to prove read access."""
        if self._identity is None:
            await asyncio.to_thread(self._connect)
        return self.identity()

    def _connect(self) -> None:
        try:
            if self._client is None:
                credentials, project = google.auth.default(scopes=[READ_ONLY_SCOPE])
                session = ReadOnlyAuthorizedSession(credentials, self.guard)
                self._client = storage.Client(project=project, credentials=credentials, _http=session)
                email = getattr(credentials, "service_account_email", None)
                self._identity = str(email) if email else "ADC user credentials"
            else:
                self._identity = "injected client"
            list(self._client.list_blobs(self.bucket, prefix=self.prefix, max_results=1))
        except (GoogleAuthError, api_errors.GoogleAPIError) as exc:
            self._identity = None
            self.raise_translated(exc)

    def raise_translated(self, exc: BaseException) -> NoReturn:
        """Turn a Google SDK error into a ``ConfigError`` that says how to fix it."""
        if isinstance(exc, GVAError):
            raise exc
        if isinstance(exc, DefaultCredentialsError):
            message = (
                "no Google credentials found: run `gcloud auth application-default login` or set a service account"
            )
        elif isinstance(exc, GoogleAuthError):
            message = f"Google credentials could not be used ({type(exc).__name__}); log in again"
        elif isinstance(exc, api_errors.NotFound):
            message = f"GCS bucket {self.bucket!r} was not found"
        elif isinstance(exc, (api_errors.Forbidden, api_errors.Unauthorized)):
            message = f"Google refused access to gs://{self.bucket}/{self.prefix}: storage.objects.list is needed"
        else:
            message = f"GCS request failed ({type(exc).__name__})"
        raise ConfigError(message) from None

    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        await self.preflight()
        prefixes = await self.planner.plan(self.prefix, since, None, self.list_children)
        self.warnings.extend(self.planner.warnings)
        self.folders_pruned += self.planner.pruned
        yielded = 0
        for prefix in prefixes:
            start = cursor if cursor is not None and cursor >= prefix else None
            blobs = self._client.list_blobs(self.bucket, prefix=prefix, start_offset=start)
            try:
                async for blob in self.iterate_blocking(blobs):
                    name = str(blob.name)
                    if name.endswith("/") or (cursor is not None and name <= cursor):
                        continue
                    if since is not None and blob.updated is not None and blob.updated < since:
                        self.skipped[SKIP_OLDER] += 1
                        continue
                    if yielded >= self.options.max_list:
                        self.warnings.append(f"stopped listing at max_list={self.options.max_list} objects")
                        return
                    yielded += 1
                    yield ObjectRef(
                        uri=f"gs://{self.bucket}/{name}",
                        key=name,
                        size=blob.size,
                        modified=blob.updated,
                        etag=blob.etag,
                    )
            except (GoogleAuthError, api_errors.GoogleAPIError) as exc:
                self.raise_translated(exc)

    async def open(self, ref: ObjectRef) -> AsyncGenerator[bytes, None]:
        await self.preflight()
        bucket = self._client.bucket(self.bucket)
        size = ref.size
        if size is None:
            blob = await asyncio.to_thread(bucket.get_blob, ref.key)
            size = int(blob.size or 0) if blob is not None else 0
        blob = bucket.blob(ref.key)
        for start in range(0, size, RANGE_SIZE):
            end = min(start + RANGE_SIZE, size) - 1
            yield await asyncio.to_thread(blob.download_as_bytes, start=start, end=end)

    async def list_children(self, prefix: str) -> builtins.list[str]:
        await self.preflight()

        def prefixes() -> list[str]:
            listing = self._client.list_blobs(self.bucket, prefix=prefix, delimiter="/")
            for _ in listing:  # the prefixes are only known once the pages have been read
                pass
            return sorted(str(p) for p in listing.prefixes)

        try:
            return await asyncio.to_thread(prefixes)
        except (GoogleAuthError, api_errors.GoogleAPIError) as exc:
            self.raise_translated(exc)


def from_uri(
    uri: str,
    options: SourceOptions,
    *,
    static_keys: tuple[SecretStr, SecretStr] | None = None,
) -> GCSSource:
    """Build a ``GCSSource`` from ``gs://bucket/prefix``. GCS never needs a prompt or static keys."""
    if static_keys is not None:
        raise ConfigError("static keys are only for AWS; GCS uses application default credentials")
    bucket, _, prefix = uri.strip()[len("gs://") :].partition("/")
    if not _BUCKET.match(bucket) or ".." in bucket:
        raise ConfigError(f"not a valid GCS bucket name: {bucket!r}")
    return GCSSource(bucket, prefix, options)
