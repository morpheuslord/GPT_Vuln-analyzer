"""S3Source and AwsSessionFactory against moto: read-only hook, cursors, MFA and credential errors."""

from __future__ import annotations

import gzip
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError, ParamValidationError, SSOTokenLoadError
from moto import mock_aws
from pydantic import SecretStr

from gva.errors import ConfigError, PromptRequired, ToolUnavailable
from gva.ingest.aws import AwsSessionFactory, S3Source, from_uri
from gva.ingest.guard import ReadOnlyGuard, ReadOnlyViolation
from gva.ingest.reader import ByteBudget, ObjectReader, ReadLimits
from gva.ingest.sources import SourceOptions, source_for

BUCKET = "trail-bucket"


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Fake credentials and empty AWS config files, so nothing from the real machine leaks in."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(home / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(home / "credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAFAKEFAKEFAKEFAKE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fakesecretfakesecretfakesecretfakesecret")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    return home


@pytest.fixture
def s3(aws_env: Path) -> Iterator[Any]:
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        yield client


@pytest.fixture
def api_calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """Every API call that got past the hooks: (operation, params)."""
    calls: list[tuple[str, dict[str, Any]]] = []
    original = botocore.client.BaseClient._make_api_call

    def spy(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        calls.append((operation_name, dict(api_params)))
        return original(self, operation_name, api_params)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", spy)
    return calls


def trail_key(day: datetime, n: int, region: str = "us-east-1") -> str:
    stamp = day.strftime("%Y/%m/%d")
    return f"AWSLogs/111122223333/CloudTrail/{region}/{stamp}/111122223333_CloudTrail_{region}_{n}.json.gz"


def put(s3: Any, key: str, body: bytes = b'{"Records": []}') -> None:
    s3.put_object(Bucket=BUCKET, Key=key, Body=gzip.compress(body))


def guarded_session(guard: ReadOnlyGuard) -> Any:
    return AwsSessionFactory(SourceOptions(), guard, None).guarded(boto3.Session(region_name="us-east-1"))


def operations(service: str) -> list[str]:
    return list(boto3.client(service, region_name="us-east-1").meta.service_model.operation_names)


@pytest.mark.parametrize("service", ["s3", "sts"])
def test_every_non_allowlisted_operation_rejected(s3: Any, service: str) -> None:
    from botocore import xform_name

    guard = ReadOnlyGuard()
    client = guarded_session(guard).client(service, region_name="us-east-1")
    refused = 0
    for operation in operations(service):
        method = getattr(client, xform_name(operation))
        if (
            operation in ReadOnlyGuard.AWS_OPERATIONS
            or f"{service}:{operation}" in ReadOnlyGuard.AWS_CREDENTIAL_OPERATIONS
        ):
            continue
        with pytest.raises(ReadOnlyViolation):
            method()
        refused += 1
    assert refused > (50 if service == "s3" else 3)
    assert not [c for c in guard.calls if c.split(":")[1] not in ReadOnlyGuard.AWS_OPERATIONS]
    assert s3.list_objects_v2(Bucket=BUCKET).get("KeyCount", 0) == 0
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == [BUCKET]


def test_allowlisted_operations_still_validate_params(s3: Any) -> None:
    client = guarded_session(ReadOnlyGuard()).client("s3", region_name="us-east-1")
    with pytest.raises(ParamValidationError):
        client.get_object()


def test_write_calls_with_valid_params_never_reach_moto(s3: Any, api_calls: list[Any]) -> None:
    put(s3, "keep.json.gz")
    client = guarded_session(ReadOnlyGuard()).client("s3", region_name="us-east-1")
    attempts = [
        lambda: client.put_object(Bucket=BUCKET, Key="evil", Body=b"x"),
        lambda: client.delete_object(Bucket=BUCKET, Key="keep.json.gz"),
        lambda: client.put_bucket_policy(Bucket=BUCKET, Policy="{}"),
        lambda: client.copy_object(Bucket=BUCKET, Key="copy", CopySource=f"{BUCKET}/keep.json.gz"),
        lambda: client.delete_bucket(Bucket=BUCKET),
        lambda: client.put_bucket_acl(Bucket=BUCKET, ACL="public-read"),
        lambda: client.delete_objects(Bucket=BUCKET, Delete={"Objects": [{"Key": "keep.json.gz"}]}),
    ]
    api_calls.clear()
    for attempt in attempts:
        with pytest.raises(ReadOnlyViolation):
            attempt()
    assert [k["Key"] for k in s3.list_objects_v2(Bucket=BUCKET)["Contents"]] == ["keep.json.gz"]
    assert s3.get_bucket_acl(Bucket=BUCKET)["Grants"][0]["Permission"] == "FULL_CONTROL"


def test_hook_covers_other_services_from_same_session(s3: Any) -> None:
    session = guarded_session(ReadOnlyGuard())
    with pytest.raises(ReadOnlyViolation):
        session.client("iam").create_user(UserName="backdoor")
    with pytest.raises(ReadOnlyViolation):
        session.client("kms", region_name="us-east-1").decrypt(CiphertextBlob=b"x")
    with pytest.raises(ReadOnlyViolation):
        session.client("cloudtrail", region_name="us-east-1").stop_logging(Name="trail")


async def test_preflight_returns_caller_arn(s3: Any) -> None:
    source = from_uri(f"s3://{BUCKET}/AWSLogs/", SourceOptions())
    assert source.identity() == "not checked yet"
    arn = await source.preflight()
    assert arn.startswith("arn:aws:")
    assert "sts:GetCallerIdentity" in source.guard.calls


async def test_lists_with_start_after_cursor(s3: Any, drain, api_calls: list[Any]) -> None:
    for name in ("a.log", "b.log", "c.log", "dir/"):
        s3.put_object(Bucket=BUCKET, Key=name, Body=b"x")
    source = from_uri(f"s3://{BUCKET}/", SourceOptions())
    refs = await drain(source, cursor="a.log")
    assert [r.key for r in refs] == ["b.log", "c.log"]
    assert refs[0].uri == f"s3://{BUCKET}/b.log" and refs[0].size == 1 and refs[0].etag
    listing = [params for op, params in api_calls if op == "ListObjectsV2"]
    assert listing[-1]["StartAfter"] == "a.log"


async def test_since_uses_planner_prefixes(s3: Any, drain, api_calls: list[Any]) -> None:
    today = datetime(2026, 12, 16, tzinfo=UTC)
    for offset in range(5):
        put(s3, trail_key(today - timedelta(days=offset), offset))
    source = from_uri(f"s3://{BUCKET}/AWSLogs/", SourceOptions())
    since = datetime(2026, 12, 15, tzinfo=UTC)
    refs = await drain(source, since=datetime(2000, 1, 1, tzinfo=UTC))  # moto sets LastModified to now
    assert len(refs) == 5
    api_calls.clear()
    source = from_uri(f"s3://{BUCKET}/AWSLogs/", SourceOptions())
    refs = [r async for r in source.list(since, None)]
    assert sorted(r.key for r in refs) == sorted([trail_key(today, 0), trail_key(today - timedelta(days=1), 1)])
    listed_prefixes = {p["Prefix"] for op, p in api_calls if op == "ListObjectsV2" and "Delimiter" not in p}
    assert all("/2026/12/1" in prefix for prefix in listed_prefixes)


async def test_open_streams_body(s3: Any, drain) -> None:
    s3.put_object(Bucket=BUCKET, Key="big.log", Body=b"y" * 200_000)
    source = from_uri(f"s3://{BUCKET}/", SourceOptions())
    (ref,) = await drain(source)
    data = b"".join([chunk async for chunk in source.open(ref)])
    assert data == b"y" * 200_000


async def test_reader_over_s3_decompresses(s3: Any, drain) -> None:
    put(s3, "trail.json.gz", b'{"Records": [{"eventName": "StopLogging"}]}')
    source = from_uri(f"s3://{BUCKET}/", SourceOptions())
    (ref,) = await drain(source)
    result = await ObjectReader(ByteBudget(ReadLimits())).read(source, ref)
    assert result.compression == "gzip" and "StopLogging" in (result.text or "")


async def test_access_denied_on_one_object_is_reported_by_reader(s3: Any, drain, monkeypatch) -> None:
    s3.put_object(Bucket=BUCKET, Key="a.log", Body=b"ok\n")
    s3.put_object(Bucket=BUCKET, Key="b.log", Body=b"no\n")
    source = from_uri(f"s3://{BUCKET}/", SourceOptions())
    refs = await drain(source)
    original = source._client.get_object

    def deny(**params: Any) -> Any:
        if params["Key"] == "b.log":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetObject")
        return original(**params)

    monkeypatch.setattr(source._client, "get_object", deny)
    reader = ObjectReader(ByteBudget(ReadLimits()))
    good, bad = [await reader.read(source, ref) for ref in refs]
    assert good.text == "ok\n" and good.error is None
    assert bad.error and "AccessDenied" in bad.error and bad.truncated


async def test_listing_missing_bucket_is_config_error(s3: Any, drain) -> None:
    source = from_uri("s3://no-such-bucket-here/", SourceOptions(region="us-east-1"))
    with pytest.raises(ConfigError):
        await drain(source)


def write_mfa_profile(home: Path, role: bool = True) -> None:
    role_lines = "role_arn = arn:aws:iam::111122223333:role/audit\nsource_profile = base\n" if role else ""
    (home / "config").write_text(
        f"[profile audit]\n{role_lines}mfa_serial = arn:aws:iam::111122223333:mfa/alice\nregion = us-east-1\n"
    )
    (home / "credentials").write_text(
        "[base]\naws_access_key_id = AKIABASEBASEBASEBASE\naws_secret_access_key = basesecretbasesecretbasesecret\n"
        "[audit]\naws_access_key_id = AKIABASEBASEBASEBASE\naws_secret_access_key = basesecretbasesecretbasesecret\n"
    )


def test_mfa_profile_uses_token_and_never_blocks(s3: Any, aws_env: Path, api_calls: list[Any]) -> None:
    write_mfa_profile(aws_env)
    options = SourceOptions(profile="audit", mfa_token=SecretStr("123456"))
    guard = ReadOnlyGuard()
    session = AwsSessionFactory(options, guard, prompt=None).build()
    assume = [params for op, params in api_calls if op == "AssumeRole"]
    assert assume and assume[0]["TokenCode"] == "123456"
    assert assume[0]["SerialNumber"] == "arn:aws:iam::111122223333:mfa/alice"
    assert assume[0]["RoleArn"] == "arn:aws:iam::111122223333:role/audit"
    assert "assumed-role" in AwsSessionFactory(options, guard, None).preflight(session)


def test_mfa_needed_without_token_or_prompt_raises_prompt_required(s3: Any, aws_env: Path) -> None:
    write_mfa_profile(aws_env)
    with pytest.raises(PromptRequired):
        AwsSessionFactory(SourceOptions(profile="audit"), ReadOnlyGuard(), prompt=None).build()


def test_prompt_callback_used_for_mfa(s3: Any, aws_env: Path, api_calls: list[Any]) -> None:
    write_mfa_profile(aws_env)
    asked: list[tuple[str, bool]] = []

    def prompt(message: str, secret: bool) -> str:
        asked.append((message, secret))
        return " 654321 "

    AwsSessionFactory(SourceOptions(profile="audit"), ReadOnlyGuard(), prompt).build()
    assert asked == [("MFA code for arn:aws:iam::111122223333:mfa/alice", True)]
    assert [p["TokenCode"] for op, p in api_calls if op == "AssumeRole"] == ["654321"]


def test_get_session_token_path(s3: Any, api_calls: list[Any]) -> None:
    options = SourceOptions(mfa_serial="arn:aws:iam::111122223333:mfa/bob", mfa_token=SecretStr("111111"))
    AwsSessionFactory(options, ReadOnlyGuard(), None).build()
    tokens = [p for op, p in api_calls if op == "GetSessionToken"]
    assert tokens == [{"SerialNumber": "arn:aws:iam::111122223333:mfa/bob", "TokenCode": "111111"}]


def test_explicit_role_arn_with_external_id(s3: Any, api_calls: list[Any]) -> None:
    options = SourceOptions(role_arn="arn:aws:iam::111122223333:role/reader", external_id="ext-1")
    AwsSessionFactory(options, ReadOnlyGuard(), None).build()
    (assume,) = [p for op, p in api_calls if op == "AssumeRole"]
    assert assume["ExternalId"] == "ext-1" and "TokenCode" not in assume


def test_expired_sso_token_is_config_error(s3: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def expired(*args: Any, **kwargs: Any) -> Any:
        raise SSOTokenLoadError(error_msg="token expired")

    # The profile has to exist in the AWS config files: the factory reads it to spot MFA roles.
    config = tmp_path / "config"
    config.write_text("[profile sso-dev]\nregion = us-east-1\n", encoding="utf-8")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setattr("botocore.credentials.CredentialResolver.load_credentials", expired)
    factory = AwsSessionFactory(SourceOptions(profile="sso-dev"), ReadOnlyGuard(), None)
    monkeypatch.setattr(factory, "_base_session", lambda: boto3.Session(region_name="us-east-1"))
    session = factory.build()
    with pytest.raises(ConfigError) as excinfo:
        factory.preflight(session)
    assert "aws sso login --profile sso-dev" in str(excinfo.value)


def test_missing_profile_config_error(s3: Any) -> None:
    with pytest.raises(ConfigError) as excinfo:
        AwsSessionFactory(SourceOptions(profile="ghost"), ReadOnlyGuard(), None).build()
    assert "ghost" in str(excinfo.value)


def test_bad_credentials_are_config_error_without_secret(s3: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    factory = AwsSessionFactory(SourceOptions(), ReadOnlyGuard(), None)
    error = ClientError(
        {"Error": {"Code": "InvalidClientTokenId", "Message": "AKIASECRETVALUE bad"}}, "GetCallerIdentity"
    )
    with pytest.raises(ConfigError) as excinfo:
        factory.raise_translated(error)
    assert "InvalidClientTokenId" in str(excinfo.value)
    assert "AKIASECRETVALUE" not in str(excinfo.value)


def test_static_keys_held_as_secretstr_never_in_repr(s3: Any) -> None:
    keys = (SecretStr("AKIASTATICSTATICSTAT"), SecretStr("staticsecretstaticsecretstaticsecret"))
    source = from_uri(f"s3://{BUCKET}/", SourceOptions(), static_keys=keys)
    assert "staticsecret" not in repr(source.factory.static_keys)
    assert "staticsecret" not in source.describe()
    session = source.factory.build()
    assert session.get_credentials().access_key == "AKIASTATICSTATICSTAT"


def test_no_credentials_written_to_disk(s3: Any, aws_env: Path, tmp_path: Path) -> None:
    write_mfa_profile(aws_env)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    options = SourceOptions(profile="audit", mfa_token=SecretStr("123456"))
    factory = AwsSessionFactory(options, ReadOnlyGuard(), None)
    factory.preflight(factory.build())
    after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert after == before


@pytest.mark.parametrize("uri", ["s3://", "s3://UPPER", "s3://a", "s3://-bad-/x", "s3://a..b/x", "s3://" + "b" * 70])
def test_bad_bucket_names_config_error(uri: str) -> None:
    with pytest.raises(ConfigError):
        from_uri(uri, SourceOptions())


def test_dotdot_prefix_is_a_literal_key_prefix() -> None:
    source = from_uri("s3://bucket/../x", SourceOptions())
    assert source.bucket == "bucket" and source.prefix == "../x"


def test_source_for_s3(settings: Any) -> None:
    source = source_for("s3://bucket/AWSLogs/", settings, profile="prod")
    assert isinstance(source, S3Source)
    assert source.describe() == "s3://bucket/AWSLogs/ (profile prod)"


def test_boto3_missing_gives_install_hint(settings: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    monkeypatch.delitem(sys.modules, "gva.ingest.aws", raising=False)
    with pytest.raises(ToolUnavailable) as excinfo:
        source_for("s3://bucket/x", settings)
    assert "gva-analyzer[aws]" in (excinfo.value.install_hint or "")
