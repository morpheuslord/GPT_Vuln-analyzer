"""Read Azure Activity, Entra sign-in and NSG/VNet flow logs from Blob Storage, read-only.

Credentials come from ``DefaultAzureCredential`` (environment, workload identity, managed
identity, Azure CLI and friends). The container client gets one extra pipeline policy that
refuses every HTTP method except GET and HEAD before the request reaches the network.
"""

from __future__ import annotations

import asyncio
import base64
import builtins
import json
import re
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import datetime
from typing import Any, ClassVar, NoReturn

from azure.core.exceptions import AzureError, ClientAuthenticationError, HttpResponseError, ResourceNotFoundError
from azure.core.pipeline import PipelineRequest
from azure.core.pipeline.policies import SansIOHTTPPolicy
from azure.identity import CredentialUnavailableError, DefaultAzureCredential
from azure.storage.blob import ContainerClient
from pydantic import SecretStr

from gva.errors import ConfigError, GVAError
from gva.ingest.guard import ReadOnlyGuard
from gva.ingest.planner import KeyPlanner
from gva.ingest.sources import SKIP_OLDER, LogSource, ObjectRef, SourceOptions

STORAGE_SCOPE = "https://storage.azure.com/.default"
_ACCOUNT = re.compile(r"^[a-z0-9]{3,24}$")
_CONTAINER = re.compile(r"^(?!.*--)[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$|^\$logs$|^insights-[a-z0-9-]{1,54}$")


class ReadOnlyHttpPolicy(SansIOHTTPPolicy):  # type: ignore[type-arg]
    """Pipeline policy that refuses any request other than GET or HEAD."""

    def __init__(self, guard: ReadOnlyGuard) -> None:
        super().__init__()
        self.guard = guard

    def on_request(self, request: PipelineRequest[Any]) -> None:
        self.guard.check_http(request.http_request.method, request.http_request.url)


class AzureBlobSource(LogSource):
    """Lists and streams blobs under ``az://account/container/prefix``."""

    READ_ERRORS: ClassVar[tuple[type[Exception], ...]] = (*LogSource.READ_ERRORS, AzureError)

    def __init__(
        self,
        account: str,
        container: str,
        prefix: str,
        options: SourceOptions,
        *,
        credential: Any = None,
        client: Any = None,
        transport: Any = None,
        guard: ReadOnlyGuard | None = None,
    ) -> None:
        super().__init__()
        self.account = account
        self.container = container
        self.prefix = prefix
        self.options = options
        self.guard = guard or ReadOnlyGuard()
        self._credential = credential
        self._client = client
        self._transport = transport
        self._identity: str | None = None
        self.planner = KeyPlanner()

    def describe(self) -> str:
        return f"az://{self.account}/{self.container}/{self.prefix} (DefaultAzureCredential)"

    def identity(self) -> str:
        return self._identity or "not checked yet"

    def container_client(self) -> Any:
        """The guarded ``ContainerClient`` (built on first use)."""
        if self._client is None:
            if self._credential is None:
                self._credential = DefaultAzureCredential()
            extra = {"transport": self._transport} if self._transport is not None else {}
            self._client = ContainerClient(
                f"https://{self.account}.blob.core.windows.net",
                self.container,
                credential=self._credential,
                _additional_pipeline_policies=[ReadOnlyHttpPolicy(self.guard)],
                **extra,
            )
        return self._client

    async def preflight(self) -> str:
        """Get a token, show who it belongs to, and read the container's properties."""
        if self._identity is None:
            await asyncio.to_thread(self._connect)
        return self.identity()

    def _connect(self) -> None:
        try:
            client = self.container_client()
            identity = "injected client"
            if self._credential is not None:
                identity = self.describe_token(self._credential.get_token(STORAGE_SCOPE).token)
            client.get_container_properties()
            self._identity = identity
        except (AzureError, CredentialUnavailableError) as exc:
            self.raise_translated(exc)

    @staticmethod
    def describe_token(token: str) -> str:
        """Name the principal in an access token, for display only (the signature is not checked)."""
        try:
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (IndexError, ValueError, TypeError):
            return "unknown identity"
        if not isinstance(claims, dict):
            return "unknown identity"
        name = next(
            (str(claims[k]) for k in ("upn", "unique_name", "preferred_username", "appid", "oid") if claims.get(k)),
            "unknown identity",
        )
        tenant = claims.get("tid")
        return f"{name[:200]} (tenant {str(tenant)[:64]})" if tenant else name[:200]

    def raise_translated(self, exc: BaseException) -> NoReturn:
        """Turn an Azure SDK error into a ``ConfigError`` that says how to fix it."""
        if isinstance(exc, GVAError):
            raise exc
        if isinstance(exc, (CredentialUnavailableError, ClientAuthenticationError)):
            message = "no usable Azure credentials: run `az login` or configure a managed or workload identity"
        elif isinstance(exc, ResourceNotFoundError):
            message = f"Azure container {self.account}/{self.container} was not found"
        elif isinstance(exc, HttpResponseError) and exc.status_code in {401, 403}:
            message = (
                f"Azure refused access to {self.account}/{self.container}: the Storage Blob Data Reader role is needed"
            )
        else:
            message = f"Azure request failed ({type(exc).__name__})"
        raise ConfigError(message) from None

    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        await self.preflight()
        prefixes = await self.planner.plan(self.prefix, since, None, self.list_children)
        self.warnings.extend(self.planner.warnings)
        self.folders_pruned += self.planner.pruned
        yielded = 0
        for prefix in prefixes:
            try:
                async for blob in self.iterate_blocking(self.container_client().list_blobs(name_starts_with=prefix)):
                    name = str(blob.name)
                    if cursor is not None and name <= cursor:
                        continue
                    if since is not None and blob.last_modified is not None and blob.last_modified < since:
                        self.skipped[SKIP_OLDER] += 1
                        continue
                    if yielded >= self.options.max_list:
                        self.warnings.append(f"stopped listing at max_list={self.options.max_list} objects")
                        return
                    yielded += 1
                    yield ObjectRef(
                        uri=f"az://{self.account}/{self.container}/{name}",
                        key=name,
                        size=blob.size,
                        modified=blob.last_modified,
                        etag=str(blob.etag).strip('"') if blob.etag else None,
                    )
            except AzureError as exc:
                self.raise_translated(exc)

    async def open(self, ref: ObjectRef) -> AsyncGenerator[bytes, None]:
        await self.preflight()
        downloader = await asyncio.to_thread(self.container_client().download_blob, ref.key)
        async for chunk in self.iterate_blocking(downloader.chunks()):
            yield chunk

    async def list_children(self, prefix: str) -> builtins.list[str]:
        await self.preflight()

        def walk() -> list[str]:
            items = self.container_client().walk_blobs(name_starts_with=prefix, delimiter="/")
            return sorted(str(item.name) for item in items if str(item.name).endswith("/"))

        try:
            return await asyncio.to_thread(walk)
        except AzureError as exc:
            self.raise_translated(exc)


def from_uri(
    uri: str,
    options: SourceOptions,
    *,
    static_keys: tuple[SecretStr, SecretStr] | None = None,
) -> AzureBlobSource:
    """Build an ``AzureBlobSource`` from ``az://account/container/prefix``."""
    if static_keys is not None:
        raise ConfigError("static keys are only for AWS; Azure uses DefaultAzureCredential")
    parts = uri.strip()[len("az://") :].split("/", 2)
    if len(parts) < 2 or not _ACCOUNT.match(parts[0]) or not _CONTAINER.match(parts[1]):
        raise ConfigError("use az://<storage account>/<container>/<prefix> with a valid account and container name")
    return AzureBlobSource(parts[0], parts[1], parts[2] if len(parts) > 2 else "", options)
