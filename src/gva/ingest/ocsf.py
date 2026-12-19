"""A subset of the OCSF 1.1.0 schema: the event classes GVA maps logs into.

Every log record that GVA understands becomes one of these events. Fields carry their OCSF
meaning in ``description``; ``AttributeDictionary`` walks those descriptions so the automapper
can offer an LLM a short list of candidate attributes instead of the whole schema.

Anything a mapping does not place goes into ``unmapped`` and the original line stays in
``raw_data``, so nothing from the source is silently dropped.
"""

from __future__ import annotations

import functools
import types
import typing
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any, ClassVar, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, JsonValue, field_validator, model_validator

OCSF_VERSION: Final = "1.1.0"
RAW_DATA_MAX = 64 * 1024
MAX_TIME_MS = int(datetime(2200, 1, 1, tzinfo=UTC).timestamp() * 1000)

Port = Annotated[int, Field(ge=0, le=65535)]


class OcsfObject(BaseModel):
    """Base for every OCSF object: unknown fields are an error, not silently kept."""

    model_config = ConfigDict(extra="forbid", validate_by_name=True, validate_by_alias=True)


class Account(OcsfObject):
    uid: str | None = Field(None, description="Cloud account, subscription or project identifier")
    name: str | None = Field(None, description="Account name or alias")
    type: str | None = Field(None, description="Account type, e.g. AWS Account, Azure AD Account")


class User(OcsfObject):
    name: str | None = Field(None, description="User name, principal name or login of the identity")
    uid: str | None = Field(None, description="Unique user id, principal id, ARN or object id")
    type: str | None = Field(None, description="Identity type, e.g. IAMUser, AssumedRole, Root, ServicePrincipal")
    account: Account | None = Field(None, description="Account the user belongs to")
    email_addr: str | None = Field(None, description="User email address")


class Session(OcsfObject):
    uid: str | None = Field(None, description="Session id, access key id or correlation id of the session")
    is_mfa: bool | None = Field(None, description="Whether multi-factor authentication was used for the session")
    issuer: str | None = Field(None, description="Identity that issued the session, e.g. the role ARN")


class Actor(OcsfObject):
    user: User | None = Field(None, description="The user or principal that performed the action")
    session: Session | None = Field(None, description="Session of the acting principal")
    invoked_by: str | None = Field(None, description="Service that acted on the principal's behalf")
    app_name: str | None = Field(None, description="Client application name used by the actor")


class Location(OcsfObject):
    country: str | None = Field(None, description="Country code of the geolocation")
    city: str | None = Field(None, description="City of the geolocation")
    region: str | None = Field(None, description="Region or state of the geolocation")


class Endpoint(OcsfObject):
    ip: IPvAnyAddress | None = Field(None, description="IP address of the source or destination host, client address")
    port: Port | None = Field(None, description="Network port number of the endpoint")
    hostname: str | None = Field(None, description="Host name or domain name of the endpoint")
    uid: str | None = Field(None, description="Endpoint id, e.g. instance id or network interface id")
    domain: str | None = Field(None, description="Domain or VPC of the endpoint")
    location: Location | None = Field(None, description="Geolocation of the endpoint")


class Service(OcsfObject):
    name: str | None = Field(None, description="Name of the service or application being accessed")


class ApiRequest(OcsfObject):
    uid: str | None = Field(None, description="Request id of the API call")


class ApiResponse(OcsfObject):
    code: int | None = Field(None, description="Numeric response or status code of the API call")
    error: str | None = Field(None, description="Error code returned by the API, e.g. AccessDenied")
    error_message: str | None = Field(None, description="Error message returned by the API")


class Api(OcsfObject):
    operation: str | None = Field(None, description="API operation, action, event name or method that was called")
    service: Service | None = Field(None, description="Service that received the API call, event source")
    request: ApiRequest | None = Field(None, description="Details of the API request")
    response: ApiResponse | None = Field(None, description="Details of the API response")
    version: str | None = Field(None, description="API version")


class Cloud(OcsfObject):
    provider: str | None = Field(None, description="Cloud provider, e.g. AWS, Azure, GCP")
    region: str | None = Field(None, description="Cloud region or location of the event")
    account: Account | None = Field(None, description="Cloud account the event belongs to")
    project_uid: str | None = Field(None, description="Cloud project id (GCP project)")


class Url(OcsfObject):
    url_string: str | None = Field(None, description="Full URL or request URI")
    hostname: str | None = Field(None, description="Host name in the URL")
    path: str | None = Field(None, description="Path of the URL")
    query_string: str | None = Field(None, description="Query string of the URL")
    scheme: str | None = Field(None, description="URL scheme, e.g. http or https")
    port: Port | None = Field(None, description="Port in the URL")


class HttpRequest(OcsfObject):
    http_method: str | None = Field(None, description="HTTP request method or verb, e.g. GET, POST")
    url: Url | None = Field(None, description="Requested URL")
    user_agent: str | None = Field(None, description="HTTP user agent string of the client")
    version: str | None = Field(None, description="HTTP protocol version")
    referrer: str | None = Field(None, description="HTTP referrer header")


class HttpResponse(OcsfObject):
    code: int | None = Field(None, description="HTTP response status code")
    length: int | None = Field(None, ge=0, description="Response size in bytes")


class DnsQuery(OcsfObject):
    hostname: str | None = Field(None, description="Queried domain name, qname")
    type: str | None = Field(None, description="DNS query type, e.g. A, AAAA, TXT")
    class_: str | None = Field(None, alias="class", description="DNS query class, e.g. IN")


class DnsAnswer(OcsfObject):
    rdata: str | None = Field(None, description="Answer data of the DNS response record")
    type: str | None = Field(None, description="Record type of the DNS answer")


class ConnectionInfo(OcsfObject):
    protocol_num: int | None = Field(None, ge=0, le=255, description="IANA protocol number, e.g. 6 for TCP")
    protocol_name: str | None = Field(None, description="Network protocol name, e.g. tcp, udp")
    direction: str | None = Field(None, description="Traffic direction, inbound or outbound, ingress or egress")
    tcp_flags: int | None = Field(None, ge=0, description="TCP flags bitmask")


class Traffic(OcsfObject):
    bytes: int | None = Field(None, ge=0, description="Total bytes transferred")
    packets: int | None = Field(None, ge=0, description="Total packets transferred")


class Product(OcsfObject):
    name: str | None = Field(None, description="Name of the product that produced the log")
    vendor_name: str | None = Field(None, description="Vendor of the product that produced the log")
    version: str | None = Field(None, description="Version of the product or log format")


class Metadata(OcsfObject):
    product: Product = Field(default_factory=Product, description="Product that produced the log")
    version: Literal["1.1.0"] = Field(OCSF_VERSION, description="OCSF schema version")
    log_name: str | None = Field(None, description="Name of the log source or log type")
    uid: str | None = Field(None, description="Unique id of the original event or record")
    original_time: str | None = Field(None, description="Event time exactly as written in the source")


class FindingInfo(OcsfObject):
    title: str | None = Field(None, description="Title or name of the security finding or alert signature")
    uid: str | None = Field(None, description="Unique id of the finding or signature id")
    types: list[str] = Field(default_factory=list, description="Finding type or category labels")


class Process(OcsfObject):
    name: str | None = Field(None, description="Process or image name")
    pid: int | None = Field(None, ge=0, description="Process id")
    cmd_line: str | None = Field(None, description="Full command line of the process")


class Resource(OcsfObject):
    uid: str | None = Field(None, description="Resource id or ARN")
    name: str | None = Field(None, description="Resource name")
    type: str | None = Field(None, description="Resource type")


class OcsfEvent(OcsfObject):
    """Fields every event class shares. Subclasses fix ``class_uid`` and ``category_uid``."""

    CLASS_UID: ClassVar[int] = 0
    CATEGORY_UID: ClassVar[int] = 0

    class_uid: int = Field(0, description="OCSF event class id")
    category_uid: int = Field(0, description="OCSF category id")
    activity_id: int = Field(0, ge=0, le=99, description="Activity within the class, e.g. logon, create, read")
    type_uid: int | None = Field(None, description="class_uid * 100 + activity_id")
    time: int = Field(..., ge=0, le=MAX_TIME_MS, description="Event time, timestamp in epoch milliseconds")
    severity_id: int = Field(0, description="Severity: 0 unknown, 1 informational to 6 fatal, 99 other")
    status_id: int | None = Field(None, ge=0, le=99, description="Outcome: 1 success, 2 failure, 99 other")
    status: str | None = Field(None, description="Outcome text, result or status of the event")
    message: str | None = Field(None, description="Human-readable message or description of the event")
    metadata: Metadata = Field(default_factory=Metadata, description="Information about the log and its product")
    cloud: Cloud | None = Field(None, description="Cloud environment of the event")
    src_endpoint: Endpoint | None = Field(None, description="Source, client or initiator endpoint")
    dst_endpoint: Endpoint | None = Field(None, description="Destination, server or target endpoint")
    observables: list[dict[str, JsonValue]] = Field(default_factory=list, description="Observable values")
    raw_data: str | None = Field(None, description="The original log record")
    unmapped: dict[str, JsonValue] = Field(default_factory=dict, description="Source fields with no OCSF home")

    @field_validator("severity_id")
    @classmethod
    def _severity_in_range(cls, value: int) -> int:
        if not (0 <= value <= 6 or value == 99):
            raise ValueError("severity_id must be 0-6 or 99")
        return value

    @field_validator("raw_data")
    @classmethod
    def _cap_raw_data(cls, value: str | None) -> str | None:
        if value is not None and len(value) > RAW_DATA_MAX:
            return value[:RAW_DATA_MAX] + "...[truncated]"
        return value

    @model_validator(mode="before")
    @classmethod
    def _class_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict) and cls is not OcsfEvent:
            data = dict(data)
            data.setdefault("class_uid", cls.CLASS_UID)
            data.setdefault("category_uid", cls.CATEGORY_UID)
        return data

    @model_validator(mode="after")
    def _check_ids(self) -> OcsfEvent:
        if self.class_uid != self.CLASS_UID or self.category_uid != self.CATEGORY_UID:
            raise ValueError(f"{type(self).__name__} is class {self.CLASS_UID}, category {self.CATEGORY_UID}")
        expected = self.class_uid * 100 + self.activity_id
        if self.type_uid is None:
            self.type_uid = expected
        elif self.type_uid != expected:
            raise ValueError(f"type_uid must be {expected} (class_uid * 100 + activity_id)")
        return self


class BaseEvent(OcsfEvent):
    """A record GVA could store but not classify (OCSF Base Event)."""


class ProcessActivity(OcsfEvent):
    CLASS_UID: ClassVar[int] = 1007
    CATEGORY_UID: ClassVar[int] = 1
    actor: Actor | None = Field(None, description="Who started the process")
    process: Process | None = Field(None, description="The process that was started or stopped")
    device: Endpoint | None = Field(None, description="Host, computer or device where the process ran")


class DetectionFinding(OcsfEvent):
    CLASS_UID: ClassVar[int] = 2004
    CATEGORY_UID: ClassVar[int] = 2
    finding_info: FindingInfo = Field(default_factory=FindingInfo, description="The finding or alert")
    resources: list[Resource] = Field(default_factory=list, description="Resources the finding is about")
    actor: Actor | None = Field(None, description="Principal involved in the finding")


class AccountChange(OcsfEvent):
    CLASS_UID: ClassVar[int] = 3001
    CATEGORY_UID: ClassVar[int] = 3
    actor: Actor | None = Field(None, description="Who changed the account")
    user: User | None = Field(None, description="The account or user that was changed, target user")
    api: Api | None = Field(None, description="API call that made the change")


class Authentication(OcsfEvent):
    CLASS_UID: ClassVar[int] = 3002
    CATEGORY_UID: ClassVar[int] = 3
    actor: Actor | None = Field(None, description="Who requested the logon")
    user: User | None = Field(None, description="User or account that signed in, login name")
    session: Session | None = Field(None, description="The authenticated session")
    auth_protocol: str | None = Field(None, description="Authentication protocol or method, e.g. password, saml")
    is_mfa: bool | None = Field(None, description="Whether multi-factor authentication was used")
    logon_type: str | None = Field(None, description="Logon type, e.g. interactive, network")
    service: Service | None = Field(None, description="Application or service signed in to")
    http_request: HttpRequest | None = Field(None, description="HTTP details of the sign-in request")


class NetworkActivity(OcsfEvent):
    CLASS_UID: ClassVar[int] = 4001
    CATEGORY_UID: ClassVar[int] = 4
    connection_info: ConnectionInfo | None = Field(None, description="Protocol and direction of the connection")
    traffic: Traffic | None = Field(None, description="Bytes and packets of the flow")
    start_time: int | None = Field(None, ge=0, le=MAX_TIME_MS, description="Flow start time in epoch ms")
    end_time: int | None = Field(None, ge=0, le=MAX_TIME_MS, description="Flow end time in epoch ms")
    action: str | None = Field(None, description="Action taken, e.g. ACCEPT, REJECT, allowed, denied")


class HttpActivity(OcsfEvent):
    CLASS_UID: ClassVar[int] = 4002
    CATEGORY_UID: ClassVar[int] = 4
    http_request: HttpRequest | None = Field(None, description="The HTTP request")
    http_response: HttpResponse | None = Field(None, description="The HTTP response")
    connection_info: ConnectionInfo | None = Field(None, description="Protocol of the connection")
    traffic: Traffic | None = Field(None, description="Bytes transferred")
    action: str | None = Field(None, description="Action taken by a firewall or WAF, e.g. ALLOW, BLOCK")


class DnsActivity(OcsfEvent):
    CLASS_UID: ClassVar[int] = 4003
    CATEGORY_UID: ClassVar[int] = 4
    query: DnsQuery | None = Field(None, description="The DNS query")
    answers: list[DnsAnswer] = Field(default_factory=list, description="DNS answers")
    rcode: str | None = Field(None, description="DNS response code, e.g. NOERROR, NXDOMAIN")
    connection_info: ConnectionInfo | None = Field(None, description="Protocol of the query")


class ApiActivity(OcsfEvent):
    CLASS_UID: ClassVar[int] = 6003
    CATEGORY_UID: ClassVar[int] = 6
    actor: Actor | None = Field(None, description="Principal that made the API call")
    api: Api | None = Field(None, description="The API call")
    resources: list[Resource] = Field(default_factory=list, description="Resources the call acted on")
    http_request: HttpRequest | None = Field(None, description="HTTP details of the API call, user agent")


CLASSES: dict[int, type[OcsfEvent]] = {
    cls.CLASS_UID: cls
    for cls in (
        BaseEvent,
        ProcessActivity,
        DetectionFinding,
        AccountChange,
        Authentication,
        NetworkActivity,
        HttpActivity,
        DnsActivity,
        ApiActivity,
    )
}


def validate_event(data: dict[str, Any]) -> OcsfEvent:
    """Validate a dict as the event class its ``class_uid`` names."""
    uid = data.get("class_uid")
    if not isinstance(uid, int) or isinstance(uid, bool) or uid not in CLASSES:
        raise ValueError(f"unknown OCSF class_uid: {uid!r}")
    return CLASSES[uid].model_validate(data)


class AttributeEntry(BaseModel):
    """One mappable OCSF attribute: a dotted path within one event class."""

    model_config = ConfigDict(frozen=True)

    path: str
    class_uid: int
    description: str
    type_name: str


class AttributeDictionary:
    """The mappable attributes of chosen event classes, built from the models above."""

    MAX_DEPTH = 4
    # Set by GVA itself, never by a mapping.
    EXCLUDED = frozenset({"class_uid", "category_uid", "type_uid", "metadata.version", "raw_data", "unmapped"})

    def __init__(self, entries: Iterable[AttributeEntry]) -> None:
        self.entries = list(entries)
        self._index = {(e.class_uid, e.path) for e in self.entries}

    @classmethod
    def for_classes(cls, uids: Iterable[int]) -> AttributeDictionary:
        entries: list[AttributeEntry] = []
        for uid in dict.fromkeys(uids):
            if uid not in CLASSES:
                raise ValueError(f"unknown OCSF class_uid: {uid!r}")
            entries.extend(cls._entries_for(uid))
        return cls(entries)

    def has(self, path: str, class_uid: int) -> bool:
        return (class_uid, path) in self._index

    @classmethod
    @functools.cache
    def _entries_for(cls, uid: int) -> tuple[AttributeEntry, ...]:
        return tuple(cls._walk(CLASSES[uid], "", uid, 1))

    @classmethod
    def _walk(cls, model: type[BaseModel], prefix: str, uid: int, depth: int) -> Iterable[AttributeEntry]:
        for name, info in model.model_fields.items():
            path = f"{prefix}{info.alias or name}"
            if path in cls.EXCLUDED:
                continue
            target = cls.unwrap(info.annotation)
            nested = isinstance(target, type) and issubclass(target, OcsfObject)
            yield AttributeEntry(
                path=path,
                class_uid=uid,
                description=info.description or "",
                type_name=getattr(target, "__name__", str(target)),
            )
            if nested and depth < cls.MAX_DEPTH:
                yield from cls._walk(target, f"{path}.", uid, depth + 1)

    @staticmethod
    def unwrap(annotation: Any) -> Any:
        """``X | None`` and ``Annotated[X, ...]`` become ``X``; lists and dicts stay as their origin (leaves)."""
        while True:
            origin = typing.get_origin(annotation)
            if origin is Annotated:
                annotation = typing.get_args(annotation)[0]
            elif origin in (typing.Union, types.UnionType):
                options = [a for a in typing.get_args(annotation) if a is not types.NoneType]
                if len(options) != 1:
                    return annotation
                annotation = options[0]
            else:
                return origin or annotation
