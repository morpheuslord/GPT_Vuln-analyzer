"""Value models shared by every part of the api tool.

Nothing here does I/O. ``ReplayRequest`` deliberately has no field for auth headers: the
replay executor adds credentials itself, so neither the planner nor the LLM can see or
choose them.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

LABEL_PATTERN = re.compile(r"^[a-z0-9_-]{1,32}$")
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MAX_LIST_TEXT = 64 * 1024  # a list given as text on the command line


class Identity(BaseModel):
    """One caller the operator controls: anonymous, or a user with a token in an env var."""

    model_config = ConfigDict(extra="forbid")

    label: str
    kind: Literal["anonymous", "user"] = "user"
    token_env: str | None = None
    header: str = "Authorization"
    scheme: str | None = "Bearer"
    owned: bool = False
    owns: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("label")
    @classmethod
    def _label_shape(cls, value: str) -> str:
        if not LABEL_PATTERN.match(value):
            raise ValueError("identity label must match [a-z0-9_-]{1,32}")
        return value

    @field_validator("token_env")
    @classmethod
    def _env_is_a_name(cls, value: str | None) -> str | None:
        # Operators sometimes paste the token itself; refuse anything that is not an env var name.
        if value is not None and not ENV_NAME_PATTERN.match(value):
            raise ValueError("token_env must be the NAME of an environment variable, not the token")
        if value is not None and value.startswith("eyJ"):
            raise ValueError("token_env looks like a JWT; give the environment variable name instead")
        return value

    @field_validator("header")
    @classmethod
    def _header_is_a_token(cls, value: str) -> str:
        if not re.match(r"^[A-Za-z0-9-]{1,64}$", value):
            raise ValueError("bad header name")
        return value


class ApiInputs(BaseModel):
    """What the operator gives the tool. One of spec, GraphQL path or HAR file is required."""

    model_config = ConfigDict(extra="forbid")

    base_url: str = Field(json_schema_extra={"primary": True})
    spec_path: Path | None = None
    spec_url: str | None = None
    graphql_path: str | None = None
    identities: list[Identity] = Field(default_factory=list)
    har_path: Path | None = None
    allow_state_changing: bool = False
    max_requests: int = Field(default=300, ge=1, le=5000)
    max_id_walk: int = Field(default=5, ge=1, le=50)
    max_llm_replays: int = Field(default=10, ge=0, le=100)
    version_prefixes: list[str] = Field(default_factory=list)
    extra_deny_paths: list[str] = Field(default_factory=list)

    @field_validator("identities", "version_prefixes", "extra_deny_paths", mode="before")
    @classmethod
    def _list_from_text(cls, value: Any) -> Any:
        """Accept the text the CLI hands over (``-i identities=[...]``): a JSON or YAML flow list, or for the
        plain string lists a comma-separated value. Anything already a list is left alone."""
        if not isinstance(value, str):
            return value
        text = value.strip()
        if len(text) > MAX_LIST_TEXT:
            raise ValueError("list value is too long")
        if text.startswith(("[", "{")):
            try:
                loaded = yaml.safe_load(text)
            except yaml.YAMLError:
                raise ValueError("not a valid JSON or YAML list") from None
            return [loaded] if isinstance(loaded, dict) else loaded
        return [part.strip() for part in text.split(",") if part.strip()]

    @field_validator("version_prefixes")
    @classmethod
    def _prefixes_are_clean(cls, value: list[str]) -> list[str]:
        for prefix in value:
            if not re.match(r"^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$", prefix) or ".." in prefix.split("/"):
                raise ValueError(f"bad version prefix: {prefix!r}")
        return value

    @model_validator(mode="after")
    def _needs_a_source(self) -> ApiInputs:
        if not (self.spec_path or self.spec_url or self.graphql_path or self.har_path):
            raise ValueError("give at least one of spec_path, spec_url, graphql_path or har_path")
        labels = [i.label for i in self.identities]
        if len(labels) != len(set(labels)):
            raise ValueError("identity labels must be unique")
        return self


class ParamInfo(BaseModel):
    name: str
    location: Literal["path", "query", "header", "cookie", "body"] = "query"
    type: str = "string"
    required: bool = False


class Operation(BaseModel):
    """One REST operation (or GraphQL root field) from the spec."""

    op_id: str
    method: str
    path: str
    path_params: list[ParamInfo] = Field(default_factory=list)
    query_params: list[ParamInfo] = Field(default_factory=list)
    request_schema: dict[str, Any] | None = None
    response_schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)
    secured: bool = False
    tags: list[str] = Field(default_factory=list)
    deprecated: bool = False
    credential_like: bool = False
    resource: str | None = None
    object_param: str | None = None


class ApiSpec(BaseModel):
    """A parsed API description."""

    kind: Literal["openapi", "graphql"] = "openapi"
    version: str = ""  # the document's own "openapi" or "swagger" value, e.g. "3.0.3"
    servers: list[str] = Field(default_factory=list)
    operations: list[Operation] = Field(default_factory=list)
    security_schemes: list[str] = Field(default_factory=list)
    read_only_fields: dict[str, list[str]] = Field(default_factory=dict)
    gql_types: dict[str, list[str]] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

    def operation(self, op_id: str) -> Operation:
        for op in self.operations:
            if op.op_id == op_id:
                return op
        raise KeyError(op_id)


class ReplayRequest(BaseModel):
    """A request someone wants sent. It has no auth fields: the executor adds the identity's."""

    model_config = ConfigDict(extra="forbid")

    op_id: str
    method: str
    path: str
    identity: str
    query: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    graphql_query: str | None = None
    oracle: str
    object_ref: str | None = None
    purpose: str = ""


class ReplayRecord(BaseModel):
    """What the executor sent and what came back, with secrets scrubbed."""

    request: ReplayRequest
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body_json: Any = None
    body_text: str = ""
    body_sha256: str = ""
    error: str | None = None
    elapsed_ms: float = 0.0

    MAX_JSON_DEPTH: ClassVar[int] = 64

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    @classmethod
    def too_deep(cls, data: Any) -> bool:
        """True when a parsed body nests deeper than anything a real API returns (a nesting bomb).

        Walked without recursion, so the check itself cannot blow the stack.
        """
        stack: list[tuple[Any, int]] = [(data, 0)]
        while stack:
            node, depth = stack.pop()
            if depth > cls.MAX_JSON_DEPTH:
                return True
            if isinstance(node, dict):
                stack.extend((v, depth + 1) for v in node.values())
            elif isinstance(node, list):
                stack.extend((v, depth + 1) for v in node)
        return False


class TrafficEntry(BaseModel):
    """One request seen in a recorded traffic file (passive mode)."""

    method: str
    path: str
    status: int
    identity: str
    object_ids: list[str] = Field(default_factory=list)
    body_json: Any = None
    body_text: str = ""


class ApiObservation(BaseModel):
    """Everything collect() saw: spec, replay records, and why anything was skipped."""

    base_url: str
    spec: ApiSpec | None = None
    records: list[ReplayRecord] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    refusals: list[str] = Field(default_factory=list)
    traffic: list[TrafficEntry] = Field(default_factory=list)
    inputs: ApiInputs | None = None
