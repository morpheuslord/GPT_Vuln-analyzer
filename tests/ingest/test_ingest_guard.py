"""The read-only guard: the one place that decides which cloud calls GVA may make."""

from types import SimpleNamespace

import pytest

from gva.errors import ScopeViolation
from gva.ingest.guard import ReadOnlyGuard, ReadOnlyViolation

ALLOWED = [
    "ListObjectsV2",
    "GetObject",
    "HeadObject",
    "GetBucketLocation",
    "GetCallerIdentity",
    "GetSessionToken",
    "AssumeRole",
]


@pytest.mark.parametrize("operation", ALLOWED)
def test_allowlisted_aws_operations_pass(operation: str) -> None:
    guard = ReadOnlyGuard()
    guard.check_operation("s3", operation)
    assert guard.calls == [f"s3:{operation}"]


@pytest.mark.parametrize(
    "operation",
    ["PutObject", "DeleteObject", "PutBucketPolicy", "CopyObject", "ListObjects", "", "getobject", "GetObject ", "*"],
)
def test_every_other_aws_name_refused(operation: str) -> None:
    guard = ReadOnlyGuard()
    with pytest.raises(ReadOnlyViolation) as excinfo:
        guard.check_operation("s3", operation)
    assert guard.calls == []
    assert "read" in str(excinfo.value).lower()


def test_allowlist_is_exactly_the_spec_list() -> None:
    assert frozenset(ALLOWED) == ReadOnlyGuard.AWS_OPERATIONS


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_http_get_and_head_pass(method: str) -> None:
    guard = ReadOnlyGuard()
    guard.check_http(method, "https://acct.blob.core.windows.net/c/blob?sig=SECRET")
    assert guard.calls == [f"{method} acct.blob.core.windows.net/c/blob"]


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "get", "head", "", "OPTIONS", "GET\r\nX"])
def test_http_other_methods_refused(method: str) -> None:
    guard = ReadOnlyGuard()
    with pytest.raises(ReadOnlyViolation):
        guard.check_http(method, "https://storage.googleapis.com/b/o")
    assert guard.calls == []


def test_violation_is_scope_violation_and_hides_query_secrets() -> None:
    guard = ReadOnlyGuard()
    with pytest.raises(ScopeViolation) as excinfo:
        guard.check_http("PUT", "https://acct.blob.core.windows.net/c/b?sig=TOPSECRET&sv=1")
    assert "TOPSECRET" not in str(excinfo.value)


def test_botocore_event_handler_uses_operation_model() -> None:
    guard = ReadOnlyGuard()
    model = SimpleNamespace(name="GetObject", service_model=SimpleNamespace(service_name="s3"))
    guard.on_botocore_event(model=model, params={"Bucket": "b"})
    bad = SimpleNamespace(name="DeleteObject", service_model=SimpleNamespace(service_name="s3"))
    with pytest.raises(ReadOnlyViolation):
        guard.on_botocore_event(model=bad, params={})


def test_botocore_event_without_model_is_refused() -> None:
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyGuard().on_botocore_event(params={})


@pytest.mark.parametrize(
    ("service", "operation"),
    [("sso", "GetRoleCredentials"), ("sso-oidc", "CreateToken"), ("sts", "AssumeRoleWithWebIdentity")],
)
def test_sdk_credential_calls_allowed_only_for_their_service(service: str, operation: str) -> None:
    ReadOnlyGuard().check_operation(service, operation)
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyGuard().check_operation("s3", operation)


def test_before_call_handler_checks_without_double_recording() -> None:
    guard = ReadOnlyGuard()
    model = SimpleNamespace(name="GetObject", service_model=SimpleNamespace(service_name="s3"))
    guard.on_botocore_event(model=model)
    guard.on_botocore_request(model=model)
    assert guard.calls == ["s3:GetObject"]
    with pytest.raises(ReadOnlyViolation):
        guard.on_botocore_request(model=SimpleNamespace(name="PutObject", service_model=model.service_model))
