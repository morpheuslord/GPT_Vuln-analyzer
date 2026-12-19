"""The log formats GVA knows out of the box, each written as an ordinary ``MappingSpec``.

Built-in formats go through the same ``SpecCompiler`` as specs a model proposes, so there is
one mapping engine and one set of safety checks. Field layouts follow the vendors' own
documentation; ``docs/ingest/formats.md`` lists which rows were checked against real samples.

Index paths (``principal``, ``operation``...) are only set when the source value can be stored
as is. Where the value needs converting first (an address with a port, for example), the store
takes it from the mapped OCSF event instead.
"""

from __future__ import annotations

from typing import Any

from gva.ingest.mapping import ClassRule, FieldMap, MappingSpec
from gva.ingest.parsers import ParserSpec

__all__ = ["BUILTIN_SPECS", "builtin_spec"]


def _f(source: str, target: str, transform: str = "none", value_map: dict[str, Any] | None = None) -> FieldMap:
    return FieldMap.model_validate({"source": source, "target": target, "transform": transform, "value_map": value_map})


def _spec(**data: Any) -> MappingSpec:
    data.setdefault("origin", "builtin")
    return MappingSpec.model_validate(data)


def _product(name: str, vendor: str, provider: str | None = None) -> dict[str, Any]:
    constants: dict[str, Any] = {"metadata.product.name": name, "metadata.product.vendor_name": vendor}
    if provider:
        constants["cloud.provider"] = provider
    return constants


_IAM_CHANGE = r"^(?:Create|Delete|Update)(?:User|LoginProfile|AccessKey)$|^Attach[A-Za-z]{0,40}Policy$"

CLOUDTRAIL = _spec(
    name="cloudtrail",
    parser=ParserSpec(kind="json_records", records_path="Records"),
    default_class_uid=6003,
    class_rules=[
        ClassRule(field="eventName", equals=["ConsoleLogin"], class_uid=3002, activity_id=1),
        ClassRule(field="eventName", matches=_IAM_CHANGE, class_uid=3001),
    ],
    fields=[
        _f("eventTime", "time", "iso8601"),
        _f("eventName", "api.operation"),
        _f("eventSource", "api.service.name"),
        _f("requestID", "api.request.uid"),
        _f("errorCode", "api.response.error"),
        _f("errorMessage", "api.response.error_message"),
        _f("awsRegion", "cloud.region"),
        _f("recipientAccountId", "cloud.account.uid"),
        _f("sourceIPAddress", "src_endpoint.ip", "ip"),
        _f("userAgent", "http_request.user_agent"),
        _f("userIdentity.arn", "actor.user.uid"),
        _f("userIdentity.userName", "actor.user.name"),
        _f("userIdentity.type", "actor.user.type"),
        _f("userIdentity.accountId", "actor.user.account.uid"),
        _f("userIdentity.accessKeyId", "actor.session.uid"),
        _f("userIdentity.sessionContext.attributes.mfaAuthenticated", "actor.session.is_mfa", "bool"),
        _f("userIdentity.invokedBy", "actor.invoked_by"),
        _f("additionalEventData.MFAUsed", "is_mfa", "bool"),
        _f("responseElements.ConsoleLogin", "status"),
        _f("eventID", "metadata.uid"),
        _f("eventType", "metadata.log_name"),
    ],
    constants=_product("CloudTrail", "AWS", "AWS"),
    principal="userIdentity.arn",
    operation="eventName",
    service="eventSource",
    error_code="errorCode",
    region="awsRegion",
)

_VPC_V2 = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
    "packets", "bytes", "start", "end", "action", "log-status",
]  # fmt: skip

VPC_FLOW = _spec(
    name="vpc_flow",
    parser=ParserSpec(kind="header_delimited", delimiter=" ", fields=_VPC_V2),
    default_class_uid=4001,
    fields=[
        _f("start", "time", "epoch_s"),
        _f("start", "start_time", "epoch_s"),
        _f("end", "end_time", "epoch_s"),
        _f("srcaddr", "src_endpoint.ip", "ip"),
        _f("dstaddr", "dst_endpoint.ip", "ip"),
        _f("srcport", "src_endpoint.port", "int"),
        _f("dstport", "dst_endpoint.port", "int"),
        _f("protocol", "connection_info.protocol_num", "int"),
        _f("packets", "traffic.packets", "int"),
        _f("bytes", "traffic.bytes", "int"),
        _f("action", "action"),
        _f("log-status", "status"),
        _f("account-id", "cloud.account.uid"),
        _f("region", "cloud.region"),
        _f("interface-id", "src_endpoint.uid"),
        _f("vpc-id", "src_endpoint.domain"),
        _f("flow-direction", "connection_info.direction"),
    ],
    constants=_product("VPC Flow Logs", "AWS", "AWS"),
    region="region",
)

_ALB_FIELDS = [
    "type", "time", "elb", "client:port", "target:port", "request_processing_time", "target_processing_time",
    "response_processing_time", "elb_status_code", "target_status_code", "received_bytes", "sent_bytes",
    "request", "user_agent", "ssl_cipher", "ssl_protocol", "target_group_arn", "trace_id", "domain_name",
    "chosen_cert_arn", "matched_rule_priority", "request_creation_time", "actions_executed", "redirect_url",
    "error_reason", "target:port_list", "target_status_code_list", "classification", "classification_reason",
    "conn_trace_id",
]  # fmt: skip

ALB = _spec(
    name="alb",
    parser=ParserSpec(kind="quoted_delimited", fields=_ALB_FIELDS),
    default_class_uid=4002,
    fields=[
        _f("time", "time", "iso8601"),
        _f("client:port", "src_endpoint.ip", "ip"),
        _f("target:port", "dst_endpoint.ip", "ip"),
        _f("elb", "dst_endpoint.uid"),
        _f("elb_status_code", "http_response.code", "int"),
        _f("sent_bytes", "http_response.length", "int"),
        _f("received_bytes", "traffic.bytes", "int"),
        _f("request", "http_request.url.url_string"),
        _f("user_agent", "http_request.user_agent"),
        _f("domain_name", "http_request.url.hostname"),
        _f("actions_executed", "action"),
        _f("error_reason", "status"),
        _f("trace_id", "metadata.uid"),
    ],
    constants=_product("Application Load Balancer", "AWS", "AWS"),
    error_code="error_reason",
)

ELB_CLASSIC = _spec(
    name="elb_classic",
    parser=ParserSpec(
        kind="quoted_delimited",
        fields=[
            "time",
            "elb",
            "client:port",
            "backend:port",
            "request_processing_time",
            "backend_processing_time",
            "response_processing_time",
            "elb_status_code",
            "backend_status_code",
            "received_bytes",
            "sent_bytes",
            "request",
            "user_agent",
            "ssl_cipher",
            "ssl_protocol",
        ],
    ),
    default_class_uid=4002,
    fields=[
        _f("time", "time", "iso8601"),
        _f("client:port", "src_endpoint.ip", "ip"),
        _f("backend:port", "dst_endpoint.ip", "ip"),
        _f("elb", "dst_endpoint.uid"),
        _f("elb_status_code", "http_response.code", "int"),
        _f("sent_bytes", "http_response.length", "int"),
        _f("received_bytes", "traffic.bytes", "int"),
        _f("request", "http_request.url.url_string"),
        _f("user_agent", "http_request.user_agent"),
    ],
    constants=_product("Classic Load Balancer", "AWS", "AWS"),
)

CLOUDFRONT = _spec(
    name="cloudfront",
    parser=ParserSpec(kind="w3c", delimiter="\t"),
    default_class_uid=4002,
    fields=[
        _f("_datetime", "time", "w3c_datetime"),
        _f("c-ip", "src_endpoint.ip", "ip"),
        _f("cs-method", "http_request.http_method"),
        _f("cs-uri-stem", "http_request.url.path"),
        _f("cs-uri-query", "http_request.url.query_string"),
        _f("cs(Host)", "http_request.url.hostname"),
        _f("cs-protocol", "http_request.url.scheme"),
        _f("cs(User-Agent)", "http_request.user_agent"),
        _f("cs(Referer)", "http_request.referrer"),
        _f("sc-status", "http_response.code", "int"),
        _f("sc-bytes", "http_response.length", "int"),
        _f("x-edge-location", "dst_endpoint.uid"),
        _f("x-edge-request-id", "metadata.uid"),
        _f("x-edge-result-type", "status"),
    ],
    constants=_product("CloudFront", "AWS", "AWS"),
    operation="cs-method",
)

_S3_ACCESS = (
    r"^(?P<owner>\S+) (?P<bucket>\S+) \[(?P<time>[^\]]+)\] (?P<remote_ip>\S+) (?P<requester>\S+) "
    r'(?P<request_id>\S+) (?P<operation>\S+) (?P<key>\S+) "(?P<request_uri>[^"]*)" (?P<http_status>\S+) '
    r"(?P<error_code>\S+) (?P<bytes_sent>\S+) (?P<object_size>\S+) (?P<total_time>\S+) (?P<turn_around_time>\S+) "
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)" (?P<version_id>\S+)(?: (?P<rest>.*))?$'
)

S3_ACCESS = _spec(
    name="s3_access",
    parser=ParserSpec(kind="regex", pattern=_S3_ACCESS),
    default_class_uid=6003,
    fields=[
        _f("time", "time", "clf_time"),
        _f("remote_ip", "src_endpoint.ip", "ip"),
        _f("requester", "actor.user.uid"),
        _f("operation", "api.operation"),
        _f("request_id", "api.request.uid"),
        _f("error_code", "api.response.error"),
        _f("http_status", "api.response.code", "int"),
        _f("user_agent", "http_request.user_agent"),
    ],
    constants={**_product("S3 server access logs", "AWS", "AWS"), "api.service.name": "s3.amazonaws.com"},
    principal="requester",
    operation="operation",
    error_code="error_code",
)

AWS_WAF = _spec(
    name="aws_waf",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=4002,
    fields=[
        _f("timestamp", "time", "epoch_ms"),
        _f("action", "action"),
        _f("httpRequest.clientIp", "src_endpoint.ip", "ip"),
        _f("httpRequest.country", "src_endpoint.location.country"),
        _f("httpRequest.uri", "http_request.url.path"),
        _f("httpRequest.args", "http_request.url.query_string"),
        _f("httpRequest.httpMethod", "http_request.http_method"),
        _f("httpRequest.httpVersion", "http_request.version"),
        _f("httpRequest.requestId", "metadata.uid"),
        _f("terminatingRuleId", "message"),
        _f("webaclId", "dst_endpoint.uid"),
    ],
    constants=_product("WAF", "AWS", "AWS"),
    operation="action",
)

ROUTE53_RESOLVER = _spec(
    name="route53_resolver",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=4003,
    default_activity_id=1,
    fields=[
        _f("query_timestamp", "time", "iso8601"),
        _f("query_name", "query.hostname"),
        _f("query_type", "query.type"),
        _f("query_class", "query.class"),
        _f("rcode", "rcode"),
        _f("srcaddr", "src_endpoint.ip", "ip"),
        _f("srcport", "src_endpoint.port", "int"),
        _f("srcids.instance", "src_endpoint.uid"),
        _f("vpc_id", "src_endpoint.domain"),
        _f("transport", "connection_info.protocol_name", "lower"),
        _f("account_id", "cloud.account.uid"),
        _f("region", "cloud.region"),
    ],
    constants=_product("Route 53 Resolver", "AWS", "AWS"),
    region="region",
)

GUARDDUTY = _spec(
    name="guardduty",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=2004,
    default_activity_id=1,
    fields=[
        _f("updatedAt", "time", "iso8601"),
        _f("title", "finding_info.title"),
        _f("id", "finding_info.uid"),
        _f("type", "finding_info.types"),
        _f("description", "message"),
        _f("arn", "metadata.uid"),
        _f("accountId", "cloud.account.uid"),
        _f("region", "cloud.region"),
        _f("resource.accessKeyDetails.userName", "actor.user.name"),
        _f("resource.accessKeyDetails.principalId", "actor.user.uid"),
        _f("service.action.awsApiCallAction.remoteIpDetails.ipAddressV4", "src_endpoint.ip", "ip"),
    ],
    constants=_product("GuardDuty", "AWS", "AWS"),
    principal="resource.accessKeyDetails.userName",
    operation="type",
    region="region",
)

GCP_AUDIT = _spec(
    name="gcp_audit",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=6003,
    fields=[
        _f("timestamp", "time", "iso8601"),
        _f("protoPayload.methodName", "api.operation"),
        _f("protoPayload.serviceName", "api.service.name"),
        _f("protoPayload.status.code", "api.response.code", "int"),
        _f("protoPayload.status.message", "api.response.error_message"),
        _f("protoPayload.authenticationInfo.principalEmail", "actor.user.uid"),
        _f("protoPayload.authenticationInfo.principalEmail", "actor.user.email_addr"),
        _f("protoPayload.requestMetadata.callerIp", "src_endpoint.ip", "ip"),
        _f("protoPayload.requestMetadata.callerSuppliedUserAgent", "http_request.user_agent"),
        _f("insertId", "metadata.uid"),
        _f("logName", "metadata.log_name"),
        _f("resource.labels.project_id", "cloud.project_uid"),
        _f("resource.labels.location", "cloud.region"),
    ],
    constants=_product("Cloud Audit Logs", "Google", "GCP"),
    principal="protoPayload.authenticationInfo.principalEmail",
    operation="protoPayload.methodName",
    service="protoPayload.serviceName",
    error_code="protoPayload.status.code",
    region="resource.labels.location",
)

GCP_VPC_FLOW = _spec(
    name="gcp_vpc_flow",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=4001,
    fields=[
        _f("timestamp", "time", "iso8601"),
        _f("jsonPayload.start_time", "start_time", "iso8601"),
        _f("jsonPayload.end_time", "end_time", "iso8601"),
        _f("jsonPayload.connection.src_ip", "src_endpoint.ip", "ip"),
        _f("jsonPayload.connection.dest_ip", "dst_endpoint.ip", "ip"),
        _f("jsonPayload.connection.src_port", "src_endpoint.port", "int"),
        _f("jsonPayload.connection.dest_port", "dst_endpoint.port", "int"),
        _f("jsonPayload.connection.protocol", "connection_info.protocol_num", "int"),
        _f("jsonPayload.bytes_sent", "traffic.bytes", "int"),
        _f("jsonPayload.packets_sent", "traffic.packets", "int"),
        _f("jsonPayload.reporter", "connection_info.direction"),
        _f("insertId", "metadata.uid"),
        _f("resource.labels.project_id", "cloud.project_uid"),
        _f("resource.labels.location", "cloud.region"),
    ],
    constants=_product("VPC Flow Logs", "Google", "GCP"),
    src_ip="jsonPayload.connection.src_ip",
    region="resource.labels.location",
)

_UPN_CLAIM = "identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"

AZURE_ACTIVITY = _spec(
    name="azure_activity",
    parser=ParserSpec(kind="json_records", records_path="records", bare_records=True),
    default_class_uid=6003,
    fields=[
        _f("time", "time", "iso8601"),
        _f("operationName", "api.operation"),
        _f("resultType", "status"),
        _f("properties.statusCode", "api.response.error"),
        _f("callerIpAddress", "src_endpoint.ip", "ip"),
        _f(_UPN_CLAIM, "actor.user.uid"),
        _f("identity.claims.name", "actor.user.name"),
        _f("correlationId", "metadata.uid"),
        _f("category", "metadata.log_name"),
        _f("location", "cloud.region"),
        _f("resourceId", "dst_endpoint.uid"),
    ],
    constants=_product("Activity Log", "Microsoft", "Azure"),
    principal=_UPN_CLAIM,
    operation="operationName",
    error_code="properties.statusCode",
    region="location",
)

_SIGNIN_CATEGORIES = [
    "SignInLogs",
    "NonInteractiveUserSignInLogs",
    "ServicePrincipalSignInLogs",
    "ManagedIdentitySignInLogs",
]

ENTRA_SIGNIN = _spec(
    name="entra_signin",
    parser=ParserSpec(kind="json_records", records_path="records", bare_records=True),
    default_class_uid=3002,
    default_activity_id=1,
    class_rules=[ClassRule(field="category", equals=_SIGNIN_CATEGORIES, class_uid=3002, activity_id=1)],
    fields=[
        _f("time", "time", "iso8601"),
        _f("properties.userPrincipalName", "user.name"),
        _f("properties.userId", "user.uid"),
        _f("properties.userPrincipalName", "actor.user.uid"),
        _f("properties.ipAddress", "src_endpoint.ip", "ip"),
        _f("properties.location.countryOrRegion", "src_endpoint.location.country"),
        _f("properties.status.errorCode", "status", "str"),
        _f("properties.status.failureReason", "message"),
        _f("properties.appDisplayName", "service.name"),
        _f("properties.clientAppUsed", "logon_type"),
        _f("properties.userAgent", "http_request.user_agent"),
        _f(
            "properties.authenticationRequirement",
            "is_mfa",
            "map",
            {"singleFactorAuthentication": False, "multiFactorAuthentication": True},
        ),
        _f("correlationId", "metadata.uid"),
        _f("category", "metadata.log_name"),
    ],
    constants=_product("Entra ID sign-in logs", "Microsoft", "Azure"),
    principal="properties.userPrincipalName",
    operation="operationName",
    service="properties.appDisplayName",
    error_code="properties.status.errorCode",
    src_ip="properties.ipAddress",
)

_FLOW_DIRECTION = {"I": "inbound", "O": "outbound"}
_FLOW_FIELDS = [
    _f("src_ip", "src_endpoint.ip", "ip"),
    _f("dst_ip", "dst_endpoint.ip", "ip"),
    _f("src_port", "src_endpoint.port", "int"),
    _f("dst_port", "dst_endpoint.port", "int"),
    _f("direction", "connection_info.direction", "map", _FLOW_DIRECTION),
    _f("bytes_src_to_dst", "traffic.bytes", "int"),
    _f("packets_src_to_dst", "traffic.packets", "int"),
    _f("rule", "message"),
    _f("targetResourceID", "dst_endpoint.uid"),
]

AZURE_NSG_FLOW = _spec(
    name="azure_nsg_flow",
    parser=ParserSpec(kind="azure_flow_tuples"),
    default_class_uid=4001,
    fields=[
        _f("start_time", "time", "epoch_s"),
        _f("start_time", "start_time", "epoch_s"),
        _f("protocol", "connection_info.protocol_name", "map", {"T": "tcp", "U": "udp"}),
        _f("decision", "action", "map", {"A": "allowed", "D": "denied"}),
        *_FLOW_FIELDS,
    ],
    constants=_product("NSG flow logs", "Microsoft", "Azure"),
    src_ip="src_ip",
)

AZURE_VNET_FLOW = _spec(
    name="azure_vnet_flow",
    parser=ParserSpec(kind="azure_flow_tuples"),
    default_class_uid=4001,
    fields=[
        _f("start_time", "time", "epoch_ms"),
        _f("start_time", "start_time", "epoch_ms"),
        _f("protocol", "connection_info.protocol_num", "int"),
        _f("flow_state", "status"),
        *_FLOW_FIELDS,
    ],
    constants=_product("VNet flow logs", "Microsoft", "Azure"),
    src_ip="src_ip",
)

_ZEEK_RULES = [
    ClassRule(field="_path", equals=["conn"], class_uid=4001),
    ClassRule(field="_path", equals=["dns"], class_uid=4003, activity_id=1),
    ClassRule(field="_path", equals=["http"], class_uid=4002),
]
_ZEEK_FIELDS = [
    _f("ts", "time", "epoch_s"),
    _f("id.orig_h", "src_endpoint.ip", "ip"),
    _f("id.orig_p", "src_endpoint.port", "int"),
    _f("id.resp_h", "dst_endpoint.ip", "ip"),
    _f("id.resp_p", "dst_endpoint.port", "int"),
    _f("proto", "connection_info.protocol_name"),
    _f("orig_bytes", "traffic.bytes", "int"),
    _f("orig_pkts", "traffic.packets", "int"),
    _f("conn_state", "status"),
    _f("query", "query.hostname"),
    _f("qtype_name", "query.type"),
    _f("qclass_name", "query.class"),
    _f("rcode_name", "rcode"),
    _f("method", "http_request.http_method"),
    _f("host", "http_request.url.hostname"),
    _f("uri", "http_request.url.path"),
    _f("user_agent", "http_request.user_agent"),
    _f("referrer", "http_request.referrer"),
    _f("status_code", "http_response.code", "int"),
    _f("response_body_len", "http_response.length", "int"),
    _f("uid", "metadata.uid"),
    _f("_path", "metadata.log_name"),
]

ZEEK_TSV = _spec(
    name="zeek_tsv",
    parser=ParserSpec(kind="zeek_tsv"),
    default_class_uid=4001,
    class_rules=_ZEEK_RULES,
    fields=_ZEEK_FIELDS,
    constants=_product("Zeek", "Zeek"),
    src_ip="id.orig_h",
)

ZEEK_JSON = _spec(
    name="zeek_json",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=4001,
    class_rules=[
        *_ZEEK_RULES,
        # Zeek's JSON writer leaves out _path, so fall back on fields only one log type has.
        ClassRule(field="qtype_name", matches=".", class_uid=4003, activity_id=1),
        ClassRule(field="method", matches=".", class_uid=4002),
    ],
    fields=_ZEEK_FIELDS,
    constants=_product("Zeek", "Zeek"),
    src_ip="id.orig_h",
)

SURICATA_EVE = _spec(
    name="suricata_eve",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=4001,
    class_rules=[
        ClassRule(field="event_type", equals=["alert"], class_uid=2004, activity_id=1),
        ClassRule(field="event_type", equals=["dns"], class_uid=4003, activity_id=1),
        ClassRule(field="event_type", equals=["http"], class_uid=4002),
    ],
    fields=[
        _f("timestamp", "time", "iso8601"),
        _f("src_ip", "src_endpoint.ip", "ip"),
        _f("src_port", "src_endpoint.port", "int"),
        _f("dest_ip", "dst_endpoint.ip", "ip"),
        _f("dest_port", "dst_endpoint.port", "int"),
        _f("proto", "connection_info.protocol_name", "lower"),
        _f("alert.signature", "finding_info.title"),
        _f("alert.signature_id", "finding_info.uid", "str"),
        _f("alert.category", "finding_info.types"),
        _f("alert.action", "action"),
        _f("dns.rrname", "query.hostname"),
        _f("dns.rrtype", "query.type"),
        _f("dns.rcode", "rcode"),
        _f("http.hostname", "http_request.url.hostname"),
        _f("http.url", "http_request.url.path"),
        _f("http.http_method", "http_request.http_method"),
        _f("http.http_user_agent", "http_request.user_agent"),
        _f("http.status", "http_response.code", "int"),
        _f("http.length", "http_response.length", "int"),
        _f("flow.bytes_toserver", "traffic.bytes", "int"),
        _f("flow.pkts_toserver", "traffic.packets", "int"),
        _f("flow_id", "metadata.uid", "str"),
        _f("event_type", "metadata.log_name"),
    ],
    constants=_product("Suricata", "OISF"),
    operation="event_type",
    src_ip="src_ip",
)

_SYSLOG = (
    r"^(?:<(?P<pri>\d{1,3})>)?(?:(?P<version>\d{1,2}) )?"
    r"(?P<timestamp>[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<app>[^\s:\[]{1,128})(?:\[(?P<pid>[^\]\s]{1,32})\])?"
    r"(?: (?P<procid>\S+) (?P<msgid>\S+) (?P<sd>-|\[[^\]]{0,4096}\]))?:? ?(?P<message>.*)$"
)

SYSLOG = _spec(
    name="syslog",
    parser=ParserSpec(kind="regex", pattern=_SYSLOG),
    default_class_uid=0,
    class_rules=[
        ClassRule(
            field="message",
            matches=r"Failed password|Accepted (?:password|publickey|keyboard-interactive)|authentication failure",
            class_uid=3002,
            activity_id=1,
        ),
    ],
    fields=[
        _f("timestamp", "time", "syslog_time"),
        _f("host", "dst_endpoint.hostname"),
        _f("app", "metadata.log_name"),
        _f("message", "message"),
    ],
    constants=_product("syslog", "syslog"),
    operation="app",
)

_WEB_ACCESS = (
    r"^(?P<client>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<time>[^\]]{1,64})\] "
    r'"(?P<method>[A-Z]{1,16}) (?P<path>[^"\s]*)(?: (?P<protocol>[^"]{0,32}))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?\s*$'
)

WEB_ACCESS = _spec(
    name="web_access",
    parser=ParserSpec(kind="regex", pattern=_WEB_ACCESS),
    default_class_uid=4002,
    fields=[
        _f("time", "time", "clf_time"),
        _f("client", "src_endpoint.ip", "ip"),
        _f("method", "http_request.http_method"),
        _f("path", "http_request.url.path"),
        _f("protocol", "http_request.version"),
        _f("status", "http_response.code", "int"),
        _f("size", "http_response.length", "int"),
        _f("referrer", "http_request.referrer"),
        _f("user_agent", "http_request.user_agent"),
    ],
    constants=_product("Web server access log", "Apache/nginx"),
    principal="user",
    operation="method",
)

_WINDOWS_RULES = [
    ClassRule(field=key, equals=["4624", "4625", "4634"], class_uid=3002, activity_id=1)
    for key in ("EventID", "Id", "event_id")
] + [ClassRule(field=key, equals=["4688"], class_uid=1007, activity_id=1) for key in ("EventID", "Id", "event_id")]
_WINDOWS_FIELDS = [
    _f("TimeCreated", "time", "iso8601"),
    _f("@timestamp", "time", "iso8601"),
    _f("TimeGenerated", "time", "iso8601"),
    _f("Computer", "dst_endpoint.hostname"),
    _f("MachineName", "dst_endpoint.hostname"),
    _f("Channel", "metadata.log_name"),
    _f("LogName", "metadata.log_name"),
    _f("EventRecordID", "metadata.uid", "str"),
    _f("RecordId", "metadata.uid", "str"),
    _f("EventData.TargetUserName", "user.name"),
    _f("EventData.TargetUserSid", "user.uid"),
    _f("EventData.SubjectUserName", "actor.user.name"),
    _f("EventData.SubjectUserSid", "actor.user.uid"),
    _f("EventData.IpAddress", "src_endpoint.ip", "ip"),
    _f("EventData.IpPort", "src_endpoint.port", "int"),
    _f("EventData.LogonType", "logon_type", "str"),
    _f("EventData.AuthenticationPackageName", "auth_protocol"),
    _f("EventData.NewProcessName", "process.name"),
    _f("EventData.CommandLine", "process.cmd_line"),
    _f("Message", "message"),
]

WINDOWS_JSON = _spec(
    name="windows_json",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=0,
    class_rules=_WINDOWS_RULES,
    fields=_WINDOWS_FIELDS,
    constants=_product("Windows Event Log", "Microsoft"),
    principal="EventData.TargetUserName",
    operation="EventID",
)

WINDOWS_EVTX = _spec(
    name="windows_evtx",
    parser=ParserSpec(kind="evtx"),
    default_class_uid=0,
    class_rules=_WINDOWS_RULES,
    fields=_WINDOWS_FIELDS,
    constants=_product("Windows Event Log", "Microsoft"),
    principal="EventData.TargetUserName",
    operation="EventID",
)


_LEVELS: dict[str, Any] = {
    level: severity
    for severity, names in (
        (1, ("trace", "debug", "info", "information", "informational", "notice", "verbose")),
        (3, ("warn", "warning")),
        (4, ("error", "err", "fail", "failure")),
        (5, ("critical", "crit", "alert", "severe")),
        (6, ("fatal", "emerg", "emergency", "panic")),
    )
    for name in names
    for level in (name, name.upper(), name.capitalize())
}

# Structured application logs (pino, bunyan, structlog, logrus, zap, ECS, Docker json-file...).
# Many apps name the same thing differently, so several source keys map to one attribute.
JSON_APP = _spec(
    name="json_app",
    parser=ParserSpec(kind="json_lines"),
    default_class_uid=0,
    fields=[
        _f("@timestamp", "time", "auto_time"),
        _f("timestamp", "time", "auto_time"),
        _f("time", "time", "auto_time"),
        _f("ts", "time", "auto_time"),
        _f("message", "message"),
        _f("msg", "message"),
        _f("log", "message"),
        _f("level", "severity_id", "map", _LEVELS),
        _f("severity", "severity_id", "map", _LEVELS),
        _f("levelname", "severity_id", "map", _LEVELS),
        _f("log.level", "severity_id", "map", _LEVELS),
        _f("level", "status"),
        _f("client_ip", "src_endpoint.ip", "ip"),
        _f("remote_addr", "src_endpoint.ip", "ip"),
        _f("ip", "src_endpoint.ip", "ip"),
        _f("source.ip", "src_endpoint.ip", "ip"),
        _f("host", "dst_endpoint.hostname"),
        _f("hostname", "dst_endpoint.hostname"),
        _f("logger", "metadata.log_name"),
        _f("service", "metadata.log_name"),
        _f("name", "metadata.log_name"),
    ],
    constants=_product("Application log", "application"),
    principal="user",
)

# iptables, ufw and nftables log lines, alone or after a syslog prefix.
_FIREWALL = (
    r"^(?:(?:(?P<timestamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)|(?P<isotime>\d{4}-\d\d-\d\dT[0-9:.]{8,15}"
    r"(?:Z|[+-]\d\d:?\d\d)?)) (?P<host>\S+) kernel: )?(?:\[ {0,8}\d{1,10}\.\d{1,9}\] )?"
    r"(?:\[?(?P<prefix>[A-Za-z][A-Za-z0-9 _:-]{0,48}?)\]? )?IN=(?P<in_if>\S*) OUT=(?P<out_if>\S*) "
    r"[^\n]{0,200}?SRC=(?P<src>\S+) DST=(?P<dst>\S+) [^\n]{0,200}?PROTO=(?P<proto>\S+)"
    r"(?: SPT=(?P<spt>\d{1,5}) DPT=(?P<dpt>\d{1,5}))?[^\n]{0,400}$"
)

FIREWALL_KV = _spec(
    name="firewall_kv",
    parser=ParserSpec(kind="regex", pattern=_FIREWALL),
    default_class_uid=4001,
    fields=[
        _f("timestamp", "time", "syslog_time"),
        _f("isotime", "time", "iso8601"),
        _f("host", "dst_endpoint.hostname"),
        _f("src", "src_endpoint.ip", "ip"),
        _f("dst", "dst_endpoint.ip", "ip"),
        _f("spt", "src_endpoint.port", "int"),
        _f("dpt", "dst_endpoint.port", "int"),
        _f("proto", "connection_info.protocol_name", "lower"),
        _f("prefix", "action"),
    ],
    constants=_product("Linux firewall (iptables, ufw, nftables)", "netfilter"),
)

# nginx and Apache error logs.
_WEB_ERROR = (
    r"^(?:(?P<ntime>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<nlevel>[a-z]{1,8})\] \d{1,10}#\d{1,10}: "
    r"(?:\*\d{1,20} )?(?P<nmessage>[^\n]{0,4000}?)(?:, client: (?P<nclient>[0-9A-Fa-f.:]{2,45})"
    r"(?:, server: [^,\n]{0,256})?(?:, request: \x22(?P<request>[^\x22\n]{0,2000})\x22)?[^\n]{0,2000}|)"
    r"|\[(?P<atime>[A-Z][a-z]{2} [A-Z][a-z]{2} \d\d \d\d:\d\d:\d\d(?:\.\d{1,6})? \d{4})\] "
    r"\[(?:[a-z_]{1,32}:)?(?P<alevel>[a-z]{1,8}\d?)\] (?:\[pid \d{1,10}(?::tid \d{1,20})?\] )?"
    r"(?:\[client (?P<aclient>[0-9A-Fa-f.:\[\]]{2,47}?)(?::\d{1,5})?\] )?(?P<amessage>[^\n]{0,4000}))$"
)

WEB_ERROR = _spec(
    name="web_error",
    parser=ParserSpec(kind="regex", pattern=_WEB_ERROR),
    default_class_uid=0,
    fields=[
        _f("ntime", "time", "auto_time"),
        _f("atime", "time", "auto_time"),
        _f("nlevel", "severity_id", "map", _LEVELS),
        _f("alevel", "severity_id", "map", _LEVELS),
        _f("nlevel", "status"),
        _f("alevel", "status"),
        _f("nmessage", "message"),
        _f("amessage", "message"),
        _f("nclient", "src_endpoint.ip", "ip"),
        _f("aclient", "src_endpoint.ip", "ip"),
    ],
    constants=_product("Web server error log", "Apache/nginx"),
)

BUILTIN_SPECS: tuple[MappingSpec, ...] = (
    CLOUDTRAIL,
    VPC_FLOW,
    ALB,
    ELB_CLASSIC,
    CLOUDFRONT,
    S3_ACCESS,
    AWS_WAF,
    ROUTE53_RESOLVER,
    GUARDDUTY,
    GCP_AUDIT,
    GCP_VPC_FLOW,
    AZURE_ACTIVITY,
    ENTRA_SIGNIN,
    AZURE_NSG_FLOW,
    AZURE_VNET_FLOW,
    ZEEK_TSV,
    ZEEK_JSON,
    SURICATA_EVE,
    SYSLOG,
    WEB_ACCESS,
    WINDOWS_JSON,
    WINDOWS_EVTX,
    FIREWALL_KV,
    WEB_ERROR,
    JSON_APP,
)


def builtin_spec(name: str) -> MappingSpec:
    """The built-in spec with this name; ``KeyError`` when there is none."""
    for spec in BUILTIN_SPECS:
        if spec.name == name:
            return spec
    raise KeyError(name)
