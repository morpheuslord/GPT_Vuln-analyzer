"""Read CloudTrail, VPC Flow and other AWS logs from S3, without ever being able to write.

Credentials come only from boto3's own chain: named profiles, IAM Identity Center (SSO)
profiles, assume-role profiles, environment variables, instance roles. GVA adds two things:

* MFA without blocking. boto3 answers an ``mfa_serial`` profile by reading stdin, which hangs
  unattended runs and cannot work in the web UI. GVA performs that ``AssumeRole`` (or
  ``GetSessionToken``) itself, with the code from ``mfa_token`` or from ``RunContext.prompt``.
  The temporary keys live only in the returned in-memory session.
* A read-only hook. Every session GVA builds gets a handler on ``provide-client-params`` (the
  first event of every call) and ``before-call`` that refuses any operation outside
  ``ReadOnlyGuard``'s allowlist, for every service, before a request is built.
"""

from __future__ import annotations

import asyncio
import builtins
import re
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import datetime
from typing import Any, ClassVar, NoReturn

import boto3  # type: ignore[import-untyped]
import botocore.session  # type: ignore[import-untyped]
from botocore.exceptions import (  # type: ignore[import-untyped]
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    SSOError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)
from pydantic import SecretStr

from gva.errors import ConfigError, GVAError, PromptRequired
from gva.ingest.guard import ReadOnlyGuard
from gva.ingest.planner import KeyPlanner
from gva.ingest.sources import CHUNK_SIZE, SKIP_OLDER, LogSource, ObjectRef, Prompt, SourceOptions

_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_SESSION_NAME = "gva-ingest"
# STS answers that mean "these credentials do not work", as opposed to a GVA bug.
_AUTH_CODES = frozenset(
    {
        "InvalidClientTokenId",
        "ExpiredToken",
        "ExpiredTokenException",
        "AccessDenied",
        "SignatureDoesNotMatch",
        "UnrecognizedClientException",
        "InvalidAccessKeyId",
        "AccessDeniedException",
    }
)


class AwsSessionFactory:
    """Builds a guarded ``boto3.Session`` from profile, role, MFA and (masked) static key options."""

    def __init__(
        self,
        options: SourceOptions,
        guard: ReadOnlyGuard,
        prompt: Prompt | None,
        static_keys: tuple[SecretStr, SecretStr] | None = None,
    ) -> None:
        self.options = options
        self.guard = guard
        self.prompt = prompt
        self.static_keys = static_keys

    def build(self) -> Any:
        """Return a ready session. Credential problems become ``ConfigError`` with a fix hint."""
        try:
            base = self.guarded(self._base_session())
            role_arn, mfa_serial, external_id, sts_session = self._role_settings(base)
            if role_arn is None and mfa_serial is None:
                return base
            return self.guarded(self._temporary_session(sts_session, role_arn, mfa_serial, external_id))
        except (GVAError, ClientError, BotoCoreError) as exc:
            self.raise_translated(exc)

    def guarded(self, session: Any) -> Any:
        """Attach the read-only hook to a session (before any client is created from it)."""
        session.events.register_first("provide-client-params", self.guard.on_botocore_event)
        session.events.register("before-call", self.guard.on_botocore_request)
        return session

    def preflight(self, session: Any) -> str:
        """Ask STS who we are (``GetCallerIdentity`` needs no permission) and return the ARN."""
        try:
            return str(session.client("sts").get_caller_identity()["Arn"])
        except (ClientError, BotoCoreError) as exc:
            self.raise_translated(exc)

    def raise_translated(self, exc: BaseException) -> NoReturn:
        """Turn an SDK credential error into a ``ConfigError`` that says how to fix it."""
        if isinstance(exc, GVAError):
            raise exc
        profile = self.options.profile or "default"
        if isinstance(exc, (SSOError, UnauthorizedSSOTokenError, TokenRetrievalError)):
            message = (
                f"the SSO login for profile {profile!r} is missing or expired: run `aws sso login --profile {profile}`"
            )
        elif isinstance(exc, ProfileNotFound):
            message = f"AWS profile {profile!r} was not found in the AWS config files"
        elif isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
            message = "no AWS credentials found: use --profile, an SSO profile, or AWS_* environment variables"
        elif isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            operation = getattr(exc, "operation_name", "call")
            if code in _AUTH_CODES:
                message = f"AWS refused the credentials for {operation} ({code}); check the profile, role or MFA code"
            else:
                message = f"AWS {operation} failed ({code})"
        else:
            message = f"AWS SDK error: {type(exc).__name__}"
        raise ConfigError(message) from None

    def _base_session(self) -> Any:
        if self.static_keys is not None:
            key_id, secret = self.static_keys
            return boto3.Session(
                aws_access_key_id=key_id.get_secret_value(),
                aws_secret_access_key=secret.get_secret_value(),
                region_name=self.options.region,
            )
        return boto3.Session(profile_name=self.options.profile, region_name=self.options.region)

    def _role_settings(self, base: Any) -> tuple[str | None, str | None, str | None, Any]:
        """Work out (role_arn, mfa_serial, external_id, session to call STS with).

        A profile that combines ``role_arn`` and ``mfa_serial`` is taken over from boto3 so that
        it never prompts on stdin: STS is then called with the profile's source credentials.
        """
        options = self.options
        if options.role_arn or options.mfa_serial:
            return options.role_arn, options.mfa_serial, options.external_id, base
        if options.profile is None or self.static_keys is not None:
            return None, None, None, base
        config: dict[str, Any] = botocore.session.Session(profile=options.profile).get_scoped_config()
        if not (config.get("role_arn") and config.get("mfa_serial")):
            return None, None, None, base  # boto3 handles plain profiles, SSO and roles without MFA
        source_profile = config.get("source_profile")
        sts_session = self.guarded(boto3.Session(profile_name=source_profile, region_name=options.region))
        return config["role_arn"], config["mfa_serial"], config.get("external_id"), sts_session

    def _temporary_session(
        self, sts_session: Any, role_arn: str | None, mfa_serial: str | None, external_id: str | None
    ) -> Any:
        sts = sts_session.client("sts")
        mfa: dict[str, str] = {}
        if mfa_serial:
            mfa = {"SerialNumber": mfa_serial, "TokenCode": self._mfa_code(mfa_serial)}
        if role_arn:
            extra = {"ExternalId": external_id} if external_id else {}
            response = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME, **mfa, **extra)
        else:
            response = sts.get_session_token(**mfa)
        credentials = response["Credentials"]
        return boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=self.options.region or sts_session.region_name,
        )

    def _mfa_code(self, serial: str) -> str:
        if self.options.mfa_token is not None:
            return self.options.mfa_token.get_secret_value().strip()
        if self.prompt is None:
            raise PromptRequired(f"an MFA code is needed for {serial}: pass --mfa-token or run interactively")
        return self.prompt(f"MFA code for {serial}", True).strip()


class S3Source(LogSource):
    """Lists and streams objects under ``s3://bucket/prefix`` through a guarded session."""

    READ_ERRORS: ClassVar[tuple[type[Exception], ...]] = (*LogSource.READ_ERRORS, BotoCoreError, ClientError)

    def __init__(
        self,
        bucket: str,
        prefix: str,
        options: SourceOptions,
        prompt: Prompt | None = None,
        *,
        static_keys: tuple[SecretStr, SecretStr] | None = None,
        session: Any = None,
        guard: ReadOnlyGuard | None = None,
    ) -> None:
        super().__init__()
        self.bucket = bucket
        self.prefix = prefix
        self.options = options
        self.guard = guard or ReadOnlyGuard()
        self.factory = AwsSessionFactory(options, self.guard, prompt, static_keys)
        self._session = self.factory.guarded(session) if session is not None else None
        self._client: Any = None
        self._identity: str | None = None
        self.planner = KeyPlanner()

    def describe(self) -> str:
        how = f" (profile {self.options.profile})" if self.options.profile else ""
        return f"s3://{self.bucket}/{self.prefix}{how}"

    def identity(self) -> str:
        return self._identity or "not checked yet"

    async def preflight(self) -> str:
        """Build the session, confirm who we are and find the bucket's region."""
        if self._identity is None:
            await asyncio.to_thread(self._connect)
        return self.identity()

    def _connect(self) -> None:
        if self._session is None:
            self._session = self.factory.build()
        self._identity = self.factory.preflight(self._session)
        region = self.options.region
        client = self._session.client("s3", region_name=region)
        if region is None:
            try:
                location = client.get_bucket_location(Bucket=self.bucket).get("LocationConstraint")
                client = self._session.client("s3", region_name=location or "us-east-1")
            except ClientError:
                self.warnings.append("could not read the bucket region (GetBucketLocation); using the default")
        self._client = client

    async def list(self, since: datetime | None, cursor: str | None) -> AsyncIterator[ObjectRef]:
        await self.preflight()
        prefixes = await self.planner.plan(self.prefix, since, None, self.list_children)
        self.warnings.extend(self.planner.warnings)
        self.folders_pruned += self.planner.pruned
        yielded = 0
        for prefix in prefixes:
            params: dict[str, Any] = {"Bucket": self.bucket, "Prefix": prefix}
            if cursor is not None and cursor >= prefix:
                params["StartAfter"] = cursor
            async for page in self._pages(params):
                for item in page.get("Contents", []):
                    key = item["Key"]
                    if key.endswith("/") or (cursor is not None and key <= cursor):
                        continue
                    if since is not None and item["LastModified"] < since:
                        self.skipped[SKIP_OLDER] += 1
                        continue
                    if yielded >= self.options.max_list:
                        self.warnings.append(f"stopped listing at max_list={self.options.max_list} objects")
                        return
                    yielded += 1
                    yield ObjectRef(
                        uri=f"s3://{self.bucket}/{key}",
                        key=key,
                        size=item.get("Size"),
                        modified=item.get("LastModified"),
                        etag=str(item.get("ETag", "")).strip('"') or None,
                    )

    async def open(self, ref: ObjectRef) -> AsyncGenerator[bytes, None]:
        await self.preflight()
        response = await asyncio.to_thread(self._client.get_object, Bucket=self.bucket, Key=ref.key)
        body = response["Body"]
        try:
            async for chunk in self.iterate_blocking(body.iter_chunks(CHUNK_SIZE)):
                yield chunk
        finally:
            body.close()

    async def list_children(self, prefix: str) -> builtins.list[str]:
        await self.preflight()
        children: list[str] = []
        async for page in self._pages({"Bucket": self.bucket, "Prefix": prefix, "Delimiter": "/"}):
            children.extend(str(item["Prefix"]) for item in page.get("CommonPrefixes", []))
            if len(children) > 10_000:
                break
        return children

    async def _pages(self, params: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        pages = self._client.get_paginator("list_objects_v2").paginate(**params)
        try:
            async for page in self.iterate_blocking(pages):
                yield page
        except (ClientError, BotoCoreError) as exc:
            self.factory.raise_translated(exc)


def from_uri(
    uri: str,
    options: SourceOptions,
    *,
    prompt: Prompt | None = None,
    static_keys: tuple[SecretStr, SecretStr] | None = None,
) -> S3Source:
    """Build an ``S3Source`` from ``s3://bucket/prefix`` (the prefix may be empty)."""
    rest = uri.strip()[len("s3://") :]
    bucket, _, prefix = rest.partition("/")
    if not _BUCKET.match(bucket) or ".." in bucket:
        raise ConfigError(f"not a valid S3 bucket name: {bucket!r}")
    return S3Source(bucket, prefix, options, prompt, static_keys=static_keys)
