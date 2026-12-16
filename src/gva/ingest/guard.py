"""The read-only guard every cloud source sits behind.

GVA only ever lists and reads logs. Rather than trusting each adapter to remember that, every
cloud call passes through one ``ReadOnlyGuard`` before it leaves the process: AWS calls are
checked by operation name (from a botocore event hook), GCS and Azure calls by HTTP method
(from a transport wrapper). Anything else raises ``ReadOnlyViolation``.
"""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlsplit

from gva.errors import ScopeViolation


class ReadOnlyViolation(ScopeViolation):
    """A source tried to make a call that could change something in the cloud account."""


class ReadOnlyGuard:
    """Allows only the calls needed to list and read log objects, and remembers each one.

    ``calls`` is an audit trail of what was allowed (operation names, or method plus host and
    path for HTTP). Query strings are never recorded because they can hold SAS signatures.
    """

    AWS_OPERATIONS: ClassVar[frozenset[str]] = frozenset(
        {
            "ListObjectsV2",
            "GetObject",
            "HeadObject",
            "GetBucketLocation",
            "GetCallerIdentity",
            "GetSessionToken",
            "AssumeRole",
        }
    )
    # Calls the SDK's own credential providers make to turn an SSO login or a web identity
    # token into temporary keys. They read credentials and change nothing, but they go through
    # the same hooked session, so without them SSO profiles could not work at all.
    AWS_CREDENTIAL_OPERATIONS: ClassVar[frozenset[str]] = frozenset(
        {"sso:GetRoleCredentials", "sso-oidc:CreateToken", "sts:AssumeRoleWithWebIdentity"}
    )
    HTTP_METHODS: ClassVar[frozenset[str]] = frozenset({"GET", "HEAD"})

    def __init__(self) -> None:
        self.calls: list[str] = []

    def check_operation(self, service: str, operation: str) -> None:
        """Refuse any AWS operation outside the allowlist. Names are compared exactly."""
        allowed = operation in self.AWS_OPERATIONS or f"{service}:{operation}" in self.AWS_CREDENTIAL_OPERATIONS
        if not allowed:
            raise ReadOnlyViolation(
                f"refused {service}:{operation or '(unnamed)'}: GVA only reads logs and never changes the account"
            )
        self.calls.append(f"{service}:{operation}")

    def check_http(self, method: str, url: str) -> None:
        """Refuse any HTTP method other than GET and HEAD (compared exactly, upper case)."""
        parts = urlsplit(url)
        where = f"{parts.netloc}{parts.path}"
        if method not in self.HTTP_METHODS:
            raise ReadOnlyViolation(
                f"refused HTTP {method[:16]!r} to {parts.netloc}: GVA only reads logs and never changes the account"
            )
        self.calls.append(f"{method} {where}")

    def on_botocore_event(self, model: Any = None, **_: Any) -> None:
        """botocore ``before-parameter-build`` / ``before-call`` handler.

        botocore passes the operation model as ``model``. Without one we cannot tell what the
        call is, so it is refused.
        """
        if model is None:
            raise ReadOnlyViolation("refused an AWS call without an operation model")
        self.check_operation(model.service_model.service_name, model.name)

    def on_botocore_request(self, model: Any = None, **_: Any) -> None:
        """botocore ``before-call`` handler: the same check, without recording the call twice."""
        if model is None:
            raise ReadOnlyViolation("refused an AWS call without an operation model")
        calls = len(self.calls)
        self.check_operation(model.service_model.service_name, model.name)
        del self.calls[calls:]
