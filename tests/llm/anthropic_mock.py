"""A stand-in for the Anthropic Messages API, served through respx, for tests of the Claude path.

The Anthropic SDK that Pydantic AI's ``AnthropicModel`` uses sends its requests through
``httpx2``, which respx does not patch. ``AnthropicMock`` therefore installs an ``httpx2``
mock transport in the client that ``AnthropicProvider`` builds, and hands every request to a
respx router, so tests declare routes and side effects (429 then 200, timeouts) the usual
respx way and read ``route.calls``. Nothing here opens a socket: a request no route matches
fails the test instead of going anywhere.

``FakeClaude`` is a route side effect that answers the way Claude does: it reads the output
schema and the evidence out of each request and returns a well-formed answer as a stream of
server-sent events (``message_start`` ... ``message_stop``), the shape the SDK expects, with
``usage`` and ``stop_reason`` filled in. It answers in JSON text when the request asks for
native structured output and with a ``tool_use`` block when it offers an output tool.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx
import httpx2
import respx

API = "https://api.anthropic.com"
MESSAGES = "/v1/messages"
# Never a real key: it only has to look like one to the SDK. Tests check it never leaks.
FAKE_KEY = "sk-ant-test-not-real"

_EVIDENCE = re.compile(r"<<EVIDENCE (?P<tag>[0-9a-f]+)>>\n(?P<body>.*)\n<<END EVIDENCE (?P=tag)>>", re.DOTALL)


@dataclass
class Captured:
    """One request the SDK sent, as the API would have received it."""

    url: str
    headers: dict[str, str]
    raw: str
    body: dict[str, Any]

    @property
    def model(self) -> str:
        return str(self.body["model"])

    def system_text(self) -> str:
        system = self.body.get("system", "")
        if isinstance(system, str):
            return system
        return "\n".join(block.get("text", "") for block in system)

    def strings(self) -> Iterator[str]:
        """Every string anywhere in the body, decoded, so escaped characters are seen as they are."""
        yield from _strings(self.body)

    def user_texts(self) -> list[str]:
        return [
            block.get("text", "") if isinstance(block, dict) else str(block)
            for message in self.body["messages"]
            if message["role"] == "user"
            for block in (message["content"] if isinstance(message["content"], list) else [message["content"]])
        ]

    def evidence(self) -> dict[str, Any]:
        """The JSON fenced between the EVIDENCE markers of the first user message."""
        for text in self.user_texts():
            match = _EVIDENCE.search(text)
            if match:
                parsed: dict[str, Any] = json.loads(match.group("body"))
                return parsed
        raise AssertionError("no evidence block in the request")

    def output_schema(self) -> tuple[str, dict[str, Any]]:
        """``("native", schema)`` for JSON-schema output, ``("tool", schema)`` for an output tool."""
        fmt = (self.body.get("output_config") or {}).get("format")
        if fmt and fmt.get("type") == "json_schema":
            return "native", fmt["schema"]
        tools = self.body.get("tools") or []
        chosen = (self.body.get("tool_choice") or {}).get("name")
        for tool in tools:
            if chosen in (None, tool["name"]):
                return "tool:" + tool["name"], tool["input_schema"]
        raise AssertionError("the request asks for no structured output")

    def stage(self) -> str:
        """``blind``, ``reconcile`` or ``extract``, read from the output schema the request asks for."""
        _, schema = self.output_schema()
        props = schema.get("properties", {})
        if "claims" in props:
            return "blind"
        if "items" in props:
            return "reconcile"
        return "other"

    def is_retry(self) -> bool:
        """True when the conversation already holds an answer of the model (a validation retry)."""
        return any(message["role"] == "assistant" for message in self.body["messages"])


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def capture(request: httpx.Request) -> Captured:
    raw = request.content.decode("utf-8")
    return Captured(str(request.url), dict(request.headers), raw, json.loads(raw))


def _events(model: str, blocks: list[tuple[dict[str, Any], dict[str, Any]]], stop: str) -> bytes:
    """Server-sent events for one message: each block as (start block, delta)."""
    usage = {"input_tokens": 812, "output_tokens": 1, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    events: list[tuple[str, dict[str, Any]]] = [
        (
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": "msg_01FakeClaudeTest",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": usage,
                },
            },
        )
    ]
    for index, (start, delta) in enumerate(blocks):
        events += [
            ("content_block_start", {"type": "content_block_start", "index": index, "content_block": start}),
            ("content_block_delta", {"type": "content_block_delta", "index": index, "delta": delta}),
            ("content_block_stop", {"type": "content_block_stop", "index": index}),
        ]
    events += [
        (
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": stop, "stop_sequence": None},
                "usage": {"output_tokens": 233},
            },
        ),
        ("message_stop", {"type": "message_stop"}),
    ]
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events).encode()


def reply(request: Captured, output: Any) -> httpx.Response:
    """A streamed Messages API answer carrying ``output`` the way the request asked for it.

    ``output`` is a dict for a well-formed answer, or a string sent as is (malformed JSON).
    """
    mode, _ = request.output_schema()
    text = output if isinstance(output, str) else json.dumps(output)
    if mode == "native":
        blocks = [({"type": "text", "text": ""}, {"type": "text_delta", "text": text})]
        stop = "end_turn"
    else:
        name = mode.removeprefix("tool:")
        start = {"type": "tool_use", "id": "toolu_01FakeClaudeTest", "name": name, "input": {}}
        blocks = [(start, {"type": "input_json_delta", "partial_json": text})]
        stop = "tool_use"
    if not request.body.get("stream"):
        content = [{"type": "text", "text": text}] if mode == "native" else [{**start, "input": json.loads(text)}]
        message = {
            "id": "msg_01FakeClaudeTest",
            "type": "message",
            "role": "assistant",
            "model": request.model,
            "content": content,
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": {"input_tokens": 812, "output_tokens": 233},
        }
        return httpx.Response(200, json=message)
    return httpx.Response(
        200,
        content=_events(request.model, blocks, stop),
        headers={"content-type": "text/event-stream", "request-id": "req_fake"},
    )


def api_error(status: int, kind: str, message: str, *, retry_after_ms: int | None = 1) -> httpx.Response:
    """An Anthropic error body (``{"type": "error", "error": {...}}``) with the given status."""
    headers = {"request-id": "req_fake_error"}
    if retry_after_ms is not None:
        headers["retry-after-ms"] = str(retry_after_ms)
    return httpx.Response(status, json={"type": "error", "error": {"type": kind, "message": message}}, headers=headers)


@dataclass
class FakeClaude:
    """A route side effect that answers every request well, from the evidence it was sent.

    Blind pass: one claim per subject in the evidence, citing that subject's first fact.
    Reconcile: AGREE with each deterministic finding (citing its facts), plus one ADD per
    subject titled ``add_title`` when that is set. Subjects are written exactly as the
    evidence writes them (placeholders), the way the instructions tell a model to.
    ``script`` may replace the answer for given call numbers (1-based), for malformed answers.
    """

    add_title: str | None = "Service banner discloses its version"
    script: dict[int, Callable[[Captured], httpx.Response]] = field(default_factory=dict)
    seen: list[Captured] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        captured = capture(request)
        self.seen.append(captured)
        number = len(self.seen)
        if number in self.script:
            return self.script[number](captured)
        return reply(captured, self.answer(captured))

    def answer(self, request: Captured) -> dict[str, Any]:
        stage = request.stage()
        evidence = request.evidence()
        if stage == "blind":
            return self.blind(evidence)
        if stage == "reconcile":
            return self.reconcile(evidence)
        raise AssertionError(f"unexpected request for {stage} output")

    @staticmethod
    def _first_facts(pack: dict[str, Any]) -> dict[str, str]:
        """Subject placeholder -> the first fact ID the pack has for it."""
        firsts: dict[str, str] = {}
        for fact in pack["facts"]:
            firsts.setdefault(fact["subject"], fact["fact_id"])
        return firsts

    def blind(self, pack: dict[str, Any]) -> dict[str, Any]:
        claims = [
            {
                "reasoning": "The banner fact shows an old web server release.",
                "subject": subject,
                "title": "Outdated web server release",
                "evidence_refs": [fact_id],
                "remediation": "Upgrade the web server to a supported release.",
                "severity": "medium",
                "confidence": 0.6,
            }
            for subject, fact_id in self._first_facts(pack).items()
        ]
        return {"reasoning": "Each subject reports an old web server banner.", "claims": claims}

    def reconcile(self, deps: dict[str, Any]) -> dict[str, Any]:
        items: list[dict[str, Any]] = [
            {
                "reasoning": "The cited facts support the rule.",
                "target_rule_id": det["rule_id"],
                "target_subject": det["subject"],
                "cited_fact_ids": list(det["fact_refs"]),
                "claim": None,
                "changed_from_blind": False,
                "stance": "AGREE",
            }
            for det in deps["det_findings"]
        ]
        if self.add_title is not None:
            for subject, fact_id in self._first_facts(deps["pack"]).items():
                items.append(
                    {
                        "reasoning": "The banner names the product and its version.",
                        "target_rule_id": None,
                        "target_subject": None,
                        "cited_fact_ids": [],
                        "claim": {
                            "reasoning": "The banner names the product and its version.",
                            "subject": subject,
                            "title": self.add_title,
                            "evidence_refs": [fact_id],
                            "remediation": "Hide the version in the server banner.",
                            "severity": "low",
                            "confidence": 0.7,
                        },
                        "changed_from_blind": False,
                        "stance": "ADD",
                    }
                )
        return {"reasoning": "The deterministic findings hold.", "items": items}


class AnthropicMock:
    """Routes the Anthropic SDK's HTTP traffic into a respx router; see the module docstring."""

    def __init__(self) -> None:
        self.router = respx.MockRouter(base_url=API, assert_all_called=False, assert_all_mocked=True)
        self.messages = self.router.post(MESSAGES, name="messages")
        # What the SDK computed it should wait before each retry (the test waits for none of it).
        self.retry_delays: list[float] = []

    @property
    def requests(self) -> list[Captured]:
        return [capture(call.request) for call in self.messages.calls]

    def client(self, *args: Any, **kwargs: Any) -> httpx2.AsyncClient:
        """Stands in for ``create_async_httpx2_client``: a client whose transport is the router."""
        return httpx2.AsyncClient(transport=httpx2.MockTransport(self._handle))

    async def _handle(self, request: httpx2.Request) -> httpx2.Response:
        mirrored = httpx.Request(
            request.method, str(request.url), headers=list(request.headers.multi_items()), content=request.content
        )
        try:
            response = await self.router.async_handler(mirrored)
        except httpx.TimeoutException as exc:
            raise httpx2.ReadTimeout(str(exc), request=request) from None
        except httpx.TransportError as exc:
            raise httpx2.ConnectError(str(exc), request=request) from None
        headers = [(k, v) for k, v in response.headers.multi_items() if k.lower() != "content-encoding"]
        return httpx2.Response(response.status_code, headers=headers, content=response.content)
