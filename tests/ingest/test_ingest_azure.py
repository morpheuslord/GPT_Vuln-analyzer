"""AzureBlobSource: listing, cursors, downloads, identity, errors, and the read-only pipeline policy."""

from __future__ import annotations

import base64
import json
import sys
import time
from datetime import UTC, datetime
from typing import Any

import pytest
from azure.core.credentials import AccessToken
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError, ResourceNotFoundError
from azure.core.pipeline.transport import HttpTransport
from ingest_fakes import FakeContainerClient

from gva.errors import ConfigError, ToolUnavailable
from gva.ingest.azure import AzureBlobSource, from_uri
from gva.ingest.guard import ReadOnlyGuard, ReadOnlyViolation
from gva.ingest.sources import SourceOptions, source_for


def jwt(claims: dict[str, Any]) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"eyJhbGciOiJub25lIn0.{body}.sig"


class FakeCredential:
    def __init__(self, token: str | None = None) -> None:
        self.token = token or jwt({"upn": "auditor@contoso.com", "tid": "tenant-1"})

    def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        return AccessToken(self.token, int(time.time()) + 3600)


class RecordingTransport(HttpTransport):  # type: ignore[misc]
    """Fails the test if any request reaches it."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def __enter__(self) -> RecordingTransport:
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def send(self, request: Any, **kwargs: Any) -> Any:
        self.sent.append(f"{request.method} {request.url}")
        raise AssertionError(f"request reached the transport: {request.method}")


def real_source() -> tuple[AzureBlobSource, RecordingTransport]:
    transport = RecordingTransport()
    src = AzureBlobSource(
        "acct", "insights-logs", "", SourceOptions(), credential=FakeCredential(), transport=transport
    )
    return src, transport


@pytest.mark.parametrize(
    "write",
    [
        lambda c: c.upload_blob("evil.json", b"x"),
        lambda c: c.delete_blob("PT1H.json"),
        lambda c: c.set_container_metadata({"a": "b"}),
        lambda c: c.create_container(),
        lambda c: c.delete_container(),
        lambda c: c.get_blob_client("PT1H.json").set_blob_metadata({"a": "b"}),
    ],
)
def test_real_container_client_writes_refused(write: Any) -> None:
    src, transport = real_source()
    with pytest.raises(ReadOnlyViolation):
        write(src.container_client())
    assert transport.sent == []


def test_real_container_client_reads_pass_the_policy() -> None:
    src, transport = real_source()
    with pytest.raises(AssertionError):
        src.container_client().get_container_properties()
    assert transport.sent and transport.sent[0].startswith("GET https://acct.blob.core.windows.net/insights-logs")
    assert src.guard.calls == ["GET acct.blob.core.windows.net/insights-logs"]


def fake_source(
    objects: dict[str, bytes], error: Exception | None = None
) -> tuple[AzureBlobSource, FakeContainerClient]:
    client = FakeContainerClient(objects, error=error)
    return AzureBlobSource("acct", "insights-logs", "", SourceOptions(), client=client), client


async def test_list_and_download(drain, read_bytes) -> None:
    src, client = fake_source({"b.json": b"B" * 2500, "a.json": b"A"})
    refs = await drain(src)
    assert [r.key for r in refs] == ["a.json", "b.json"]
    assert refs[1].uri == "az://acct/insights-logs/b.json" and refs[1].size == 2500
    assert refs[1].etag and '"' not in refs[1].etag
    assert await read_bytes(src, refs[1]) == b"B" * 2500
    assert "properties" in client.calls


async def test_cursor_and_prefix(drain) -> None:
    client = FakeContainerClient({"x/a": b"1", "x/b": b"2", "y/c": b"3"})
    src = AzureBlobSource("acct", "insights-logs", "x/", SourceOptions(), client=client)
    assert [r.key for r in await drain(src, cursor="x/a")] == ["x/b"]


async def test_hour_partitions_planned(drain) -> None:
    root = "resourceId=/SUBSCRIPTIONS/S1/"
    src, client = fake_source(
        {f"{root}y=2026/m=12/d=14/h=01/m=00/PT1H.json": b"1", f"{root}y=2026/m=12/d=16/h=01/m=00/PT1H.json": b"2"}
    )
    refs = await drain(src, since=datetime(2026, 12, 15, tzinfo=UTC))
    assert [r.key for r in refs] == [f"{root}y=2026/m=12/d=16/h=01/m=00/PT1H.json"]
    assert f"list '{root}y=2026/m=12/d=16/'" in client.calls


@pytest.mark.parametrize(
    ("error", "text"),
    [
        (ClientAuthenticationError("no"), "az login"),
        (ResourceNotFoundError("gone"), "not found"),
    ],
)
async def test_auth_and_missing_errors_are_config_errors(error: Exception, text: str) -> None:
    src, _ = fake_source({}, error=error)
    with pytest.raises(ConfigError) as excinfo:
        await src.preflight()
    assert text in str(excinfo.value)


async def test_forbidden_mentions_reader_role() -> None:
    error = HttpResponseError("forbidden")
    error.status_code = 403
    src, _ = fake_source({}, error=error)
    with pytest.raises(ConfigError) as excinfo:
        await src.preflight()
    assert "Storage Blob Data Reader" in str(excinfo.value)


async def test_identity_from_token_claims() -> None:
    client = FakeContainerClient({})
    src = AzureBlobSource("acct", "c-1", "", SourceOptions(), credential=FakeCredential(), client=client)
    assert await src.preflight() == "auditor@contoso.com (tenant tenant-1)"


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("garbage", "unknown identity"),
        ("a.!!!.c", "unknown identity"),
        (jwt({"appid": "app-123"}), "app-123"),
        (f"x.{base64.urlsafe_b64encode(b'[1,2]').decode()}.y", "unknown identity"),
        (jwt({"upn": "x" * 5000}), "x" * 200),
    ],
)
def test_describe_token_edge_cases(token: str, expected: str) -> None:
    assert AzureBlobSource.describe_token(token) == expected


@pytest.mark.parametrize(
    "uri", ["az://", "az://acct", "az://acct/", "az://Bad_Acct/c-1", "az://acct/a--b/x", "az://ab/c-1"]
)
def test_bad_az_uri(uri: str) -> None:
    with pytest.raises(ConfigError):
        from_uri(uri, SourceOptions())


def test_good_az_uris() -> None:
    src = from_uri("az://acct123/insights-activity-logs/resourceId=/SUBSCRIPTIONS/X/", SourceOptions())
    assert (src.account, src.container, src.prefix) == (
        "acct123",
        "insights-activity-logs",
        "resourceId=/SUBSCRIPTIONS/X/",
    )
    assert from_uri("az://acct123/$logs", SourceOptions()).prefix == ""


def test_source_for_azure(settings: Any) -> None:
    assert isinstance(source_for("az://acct123/c-1/p", settings), AzureBlobSource)


def test_missing_sdk_install_hint(settings: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "azure.storage.blob", None)
    monkeypatch.delitem(sys.modules, "gva.ingest.azure", raising=False)
    with pytest.raises(ToolUnavailable) as excinfo:
        source_for("az://acct123/c-1/x", settings)
    assert "gpt-vuln-analyzer[azure]" in (excinfo.value.install_hint or "")


def test_guard_violation_is_scope_violation_type() -> None:
    from gva.errors import ScopeViolation

    assert issubclass(ReadOnlyViolation, ScopeViolation)
    assert frozenset({"GET", "HEAD"}) == ReadOnlyGuard.HTTP_METHODS
