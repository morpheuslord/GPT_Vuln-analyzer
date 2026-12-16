"""GCSSource: listing, cursors, ranged reads, ADC errors, and the read-only HTTP session."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from typing import Any

import pytest
import requests
from google.api_core import exceptions as api_errors
from google.auth.credentials import AnonymousCredentials
from google.auth.exceptions import DefaultCredentialsError
from google.cloud import storage
from ingest_fakes import FakeGcsClient

from gva.errors import ConfigError, ToolUnavailable
from gva.ingest import gcp
from gva.ingest.gcp import GCSSource, ReadOnlyAuthorizedSession, from_uri
from gva.ingest.guard import ReadOnlyGuard, ReadOnlyViolation
from gva.ingest.sources import SourceOptions, source_for


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Record anything that would have reached the network, and never actually send it."""
    sent: list[tuple[str, str]] = []

    def fake_request(self: Any, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        sent.append((method, url))
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"items": []}'
        response.headers["Content-Type"] = "application/json"
        return response

    monkeypatch.setattr(requests.Session, "request", fake_request)
    return sent


def real_client(guard: ReadOnlyGuard) -> Any:
    credentials = AnonymousCredentials()
    return storage.Client(project="p", credentials=credentials, _http=ReadOnlyAuthorizedSession(credentials, guard))


@pytest.mark.parametrize(
    "write",
    [
        lambda c: c.bucket("b").blob("x").upload_from_string("evil"),
        lambda c: c.bucket("b").blob("x").delete(),
        lambda c: c.bucket("b").patch(),
        lambda c: c.bucket("b").delete(),
        lambda c: c.bucket("b").blob("y").rewrite(c.bucket("b").blob("x")),
        lambda c: c.create_bucket("new-bucket"),
        lambda c: c.bucket("b").blob("x").make_public(),
    ],
)
def test_real_client_write_calls_refused(write: Any, network: list[tuple[str, str]]) -> None:
    guard = ReadOnlyGuard()
    with pytest.raises(ReadOnlyViolation):
        write(real_client(guard))
    assert all(method in {"GET", "HEAD"} for method, _ in network)


def test_session_lets_get_through(network: list[tuple[str, str]]) -> None:
    guard = ReadOnlyGuard()
    session = ReadOnlyAuthorizedSession(AnonymousCredentials(), guard)
    session.request("GET", "https://storage.googleapis.com/storage/v1/b/b/o?prefix=x")
    assert network == [("GET", "https://storage.googleapis.com/storage/v1/b/b/o?prefix=x")]
    assert guard.calls == ["GET storage.googleapis.com/storage/v1/b/b/o"]


def source(objects: dict[str, bytes], **kwargs: Any) -> tuple[GCSSource, FakeGcsClient]:
    client = FakeGcsClient(objects, **kwargs)
    return GCSSource("logs-bucket", "", SourceOptions(), client=client), client


async def test_lists_with_start_offset_cursor(drain) -> None:
    gcs, client = source({"a.json": b"1", "b.json": b"22", "c.json": b"3", "folder/": b""})
    refs = await drain(gcs, cursor="a.json")
    assert [r.key for r in refs] == ["b.json", "c.json"]
    assert refs[0].uri == "gs://logs-bucket/b.json" and refs[0].size == 2 and refs[0].etag == "etag-b.json"
    assert any("start='a.json'" in call for call in client.calls)


async def test_since_filter_and_planner(drain) -> None:
    gcs, client = source(
        {
            "cloudaudit.googleapis.com/activity/2026/12/14/x.json": b"1",
            "cloudaudit.googleapis.com/activity/2026/12/16/y.json": b"2",
        }
    )
    refs = await drain(gcs, since=datetime(2026, 12, 15, tzinfo=UTC))
    assert [r.key for r in refs] == ["cloudaudit.googleapis.com/activity/2026/12/16/y.json"]
    assert any("activity/2026/12/16/" in call for call in client.calls)


async def test_open_reads_in_ranges(drain, read_bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gcp, "RANGE_SIZE", 10)
    gcs, _ = source({"big.log": bytes(range(95))})
    (ref,) = await drain(gcs)
    pieces = [piece async for piece in gcs.open(ref)]
    assert b"".join(pieces) == bytes(range(95))
    assert len(pieces) == 10


async def test_open_without_size_looks_it_up(read_bytes) -> None:
    from gva.ingest.sources import ObjectRef

    gcs, _ = source({"x.log": b"hello"})
    assert await read_bytes(gcs, ObjectRef(uri="gs://logs-bucket/x.log", key="x.log")) == b"hello"


async def test_empty_object_reads_nothing(drain, read_bytes) -> None:
    gcs, _ = source({"empty.log": b""})
    (ref,) = await drain(gcs)
    assert await read_bytes(gcs, ref) == b""


async def test_adc_missing_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_adc(*args: Any, **kwargs: Any) -> Any:
        raise DefaultCredentialsError("nothing found")

    monkeypatch.setattr(gcp.google.auth, "default", no_adc)
    with pytest.raises(ConfigError) as excinfo:
        await GCSSource("b-1", "", SourceOptions()).preflight()
    assert "gcloud auth application-default login" in str(excinfo.value)


async def test_adc_uses_read_only_scope_and_shows_service_account(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class Creds(AnonymousCredentials):  # type: ignore[misc]
        service_account_email = "reader@proj.iam.gserviceaccount.com"

    def fake_default(scopes: list[str]) -> Any:
        seen["scopes"] = scopes
        return Creds(), "proj"

    monkeypatch.setattr(gcp.google.auth, "default", fake_default)
    monkeypatch.setattr(gcp.storage, "Client", lambda **kwargs: FakeGcsClient({}))
    identity = await GCSSource("b-1", "", SourceOptions()).preflight()
    assert seen["scopes"] == ["https://www.googleapis.com/auth/devstorage.read_only"]
    assert identity == "reader@proj.iam.gserviceaccount.com"


@pytest.mark.parametrize(
    ("error", "text"),
    [(api_errors.NotFound("x"), "not found"), (api_errors.Forbidden("x"), "storage.objects.list")],
)
async def test_api_errors_become_config_errors(error: Exception, text: str, drain) -> None:
    gcs, _ = source({}, error=error)
    with pytest.raises(ConfigError) as excinfo:
        await drain(gcs)
    assert text in str(excinfo.value)


@pytest.mark.parametrize("uri", ["gs://", "gs://A", "gs://a", "gs://bad..name/x", "gs://-x-/y"])
def test_bad_gcs_uri(uri: str) -> None:
    with pytest.raises(ConfigError):
        from_uri(uri, SourceOptions())


def test_static_keys_refused_for_gcs() -> None:
    from pydantic import SecretStr

    with pytest.raises(ConfigError):
        from_uri("gs://bucket/x", SourceOptions(), static_keys=(SecretStr("a"), SecretStr("b")))


def test_source_for_gcs(settings: Any) -> None:
    gcs = source_for("gs://audit-logs/cloudaudit.googleapis.com/", settings)
    assert isinstance(gcs, GCSSource)
    assert gcs.bucket == "audit-logs" and gcs.prefix == "cloudaudit.googleapis.com/"


def test_missing_sdk_install_hint(settings: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "google.cloud.storage", None)
    monkeypatch.setitem(sys.modules, "google.cloud", None)
    monkeypatch.delitem(sys.modules, "gva.ingest.gcp", raising=False)
    with pytest.raises(ToolUnavailable) as excinfo:
        source_for("gs://bucket/x", settings)
    assert "gpt-vuln-analyzer[gcp]" in (excinfo.value.install_hint or "")
