"""Typed rule drafts and the deterministic renderer that turns them into rule text.

A model may only fill the fields of a draft. Every field is checked against a strict shape and the
renderer escapes what it writes, so nothing a model sends can add a second rule, close a block or
smuggle in extra options. ATT&CK tags are kept only when the intel snapshot knows the technique.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from gva.errors import GVAError
from gva.intel.lookup import IntelLookup, LocalIntel, NullIntel
from gva.intel.rules import RuleValidators

Name = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")]
Technique = Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
Address = Annotated[str, Field(pattern=r"^(any|\$[A-Z_]{1,30}|[0-9a-fA-F:./]{1,50})$")]
Port = Annotated[str, Field(pattern=r"^(any|[0-9]{1,5}(:[0-9]{0,5})?)$")]


class RuleDraft(BaseModel):
    """Base for drafts: no extra fields, and no control characters (such as newlines) in any text."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: ClassVar[Literal["sigma", "suricata", "yara"]]

    @model_validator(mode="after")
    def _no_control_characters(self) -> RuleDraft:
        stack: list[Any] = [self.model_dump()]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                stack.extend(list(item.keys()) + list(item.values()))
            elif isinstance(item, list):
                stack.extend(item)
            elif isinstance(item, str) and not item.isprintable():
                raise ValueError("control characters and newlines are not allowed in rule fields")
        return self


class SigmaDraft(RuleDraft):
    kind: ClassVar[Literal["sigma", "suricata", "yara"]] = "sigma"
    title: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=300)
    logsource_category: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")] | None = None
    logsource_product: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")] | None = None
    selection: dict[str, str | list[str]] = Field(min_length=1, max_length=20)
    level: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    tags: list[Technique] = Field(default=[], max_length=10)

    @model_validator(mode="after")
    def _needs_logsource(self) -> SigmaDraft:
        if not (self.logsource_category or self.logsource_product):
            raise ValueError("a Sigma rule needs a logsource category or product")
        return self

    @field_validator("selection")
    @classmethod
    def _selection_shape(cls, value: dict[str, str | list[str]]) -> dict[str, str | list[str]]:
        for key, item in value.items():
            if not re.fullmatch(r"[A-Za-z0-9_.|-]{1,60}", key):
                raise ValueError(f"bad selection field name {key[:20]!r}")
            values = item if isinstance(item, list) else [item]
            if len(values) > 20 or any(len(v) > 300 for v in values):
                raise ValueError("selection values are too long or too many")
        return value


class SuricataDraft(RuleDraft):
    kind: ClassVar[Literal["sigma", "suricata", "yara"]] = "suricata"
    action: Literal["alert"] = "alert"
    protocol: Literal["tcp", "udp", "http", "dns", "tls", "icmp", "ip"]
    src: Address = "any"
    src_port: Port = "any"
    direction: Literal["->", "<>"] = "->"
    dst: Address = "any"
    dst_port: Port = "any"
    msg: str = Field(min_length=1, max_length=120)
    content: list[str] = Field(default=[], max_length=8)
    sid: int = Field(ge=1_000_000, le=1_999_999)
    rev: int = Field(default=1, ge=1, le=100)

    @field_validator("content")
    @classmethod
    def _content_length(cls, value: list[str]) -> list[str]:
        if any(not item or len(item.encode()) > 200 for item in value):
            raise ValueError("content strings must be 1 to 200 bytes")
        return value


class YaraDraft(RuleDraft):
    kind: ClassVar[Literal["sigma", "suricata", "yara"]] = "yara"
    name: Name
    description: str = Field(default="", max_length=200)
    strings: dict[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,30}$")], str] = Field(min_length=1, max_length=20)
    condition: Literal["any of them", "all of them"] = "any of them"

    @field_validator("description")
    @classmethod
    def _ascii_description(cls, value: str) -> str:
        if not value.isascii():
            raise ValueError("YARA text must be ASCII")
        return value

    @field_validator("strings")
    @classmethod
    def _ascii_strings(cls, value: dict[str, str]) -> dict[str, str]:
        if any(not text or len(text) > 200 or not text.isascii() for text in value.values()):
            raise ValueError("YARA strings must be 1 to 200 ASCII characters")
        return value


class RenderedRule(BaseModel):
    kind: Literal["sigma", "suricata", "yara"]
    text: str
    dropped_tags: list[str] = []


class RuleRenderer:
    """Turns a validated draft into rule text. Pure and deterministic."""

    DRAFTS: ClassVar[dict[str, type[RuleDraft]]] = {"sigma": SigmaDraft, "suricata": SuricataDraft, "yara": YaraDraft}

    def draft_for(self, kind: str, payload: dict[str, Any]) -> RuleDraft:
        """Validate a model-supplied payload. Raises ``ValueError`` with a short reason on any problem."""
        model = self.DRAFTS.get(kind)
        if model is None:
            raise ValueError(f"unknown rule kind: {kind!r}")
        try:
            return model.model_validate(payload)
        except ValidationError as exc:
            problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            raise ValueError(f"invalid {kind} draft: {problems[:300]}") from exc

    def render(self, draft: RuleDraft, intel: IntelLookup | None = None) -> RenderedRule:
        if isinstance(draft, SigmaDraft):
            return self._sigma(draft, intel)
        if isinstance(draft, SuricataDraft):
            return RenderedRule(kind="suricata", text=self._suricata(draft))
        if isinstance(draft, YaraDraft):
            return RenderedRule(kind="yara", text=self._yara(draft))
        raise ValueError("unsupported draft type")

    @staticmethod
    def _sigma(draft: SigmaDraft, intel: IntelLookup | None) -> RenderedRule:
        kept = [t for t in draft.tags if intel is not None and intel.has_attack(t)]
        dropped = [t for t in draft.tags if t not in kept]
        logsource = {
            key: value
            for key, value in (("category", draft.logsource_category), ("product", draft.logsource_product))
            if value
        }
        doc: dict[str, Any] = {
            "title": draft.title,
            "status": "experimental",
            "description": draft.description or draft.title,
            "author": "gva",
            "logsource": logsource,
            "detection": {"selection": draft.selection, "condition": "selection"},
            "level": draft.level,
        }
        if kept:
            doc["tags"] = [f"attack.{t.lower()}" for t in kept]
        text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False, width=10_000)
        return RenderedRule(kind="sigma", text=text, dropped_tags=dropped)

    @staticmethod
    def _suricata(draft: SuricataDraft) -> str:
        msg = draft.msg.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")
        options = [f'msg:"{msg}";']
        for item in draft.content:
            hexed = " ".join(f"{byte:02X}" for byte in item.encode())
            options.append(f'content:"|{hexed}|";')
        options += [f"sid:{draft.sid};", f"rev:{draft.rev};"]
        head = " ".join(
            (draft.action, draft.protocol, draft.src, draft.src_port, draft.direction, draft.dst, draft.dst_port)
        )
        return f"{head} ({' '.join(options)})\n"

    @staticmethod
    def _yara(draft: YaraDraft) -> str:
        def quote(text: str) -> str:
            return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

        description = quote(draft.description or draft.name)
        lines = [f"rule {draft.name}", "{", "    meta:", f"        description = {description}"]
        lines += ['        author = "gva"', "    strings:"]
        lines += [f"        ${name} = {quote(text)} ascii" for name, text in draft.strings.items()]
        lines += ["    condition:", f"        {draft.condition}", "}"]
        return "\n".join(lines) + "\n"


class RuleDrafter:
    """The ``draft_rule`` helper a model may call: render a typed draft, validate it, report honestly.

    Limited to ``MAX_CALLS`` per run. ATT&CK tags are checked against the local intel snapshot when
    one exists; without it every tag is dropped. The answer is JSON text for the model to read.
    """

    MAX_CALLS: ClassVar[int] = 3

    def __init__(self, intel_db: Path | None = None) -> None:
        self.intel_db = intel_db
        self.calls = 0
        self.renderer = RuleRenderer()

    def _intel(self) -> IntelLookup:
        if self.intel_db is not None and self.intel_db.is_file():
            return LocalIntel(self.intel_db)
        return NullIntel()

    def draft_rule(self, kind: str, draft_json: str) -> str:
        """Render and validate one rule draft. ``kind`` is sigma, suricata or yara; ``draft_json`` is a JSON object."""
        self.calls += 1
        if self.calls > self.MAX_CALLS:
            return json.dumps({"ok": False, "error": f"rule drafting limit reached ({self.MAX_CALLS} per run)"})
        try:
            payload = json.loads(draft_json) if isinstance(draft_json, str) and len(draft_json) <= 20_000 else None
        except (ValueError, RecursionError):
            payload = None
        if not isinstance(payload, dict):
            return json.dumps({"ok": False, "error": "draft_json must be a JSON object of at most 20000 characters"})
        try:
            draft = self.renderer.draft_for(str(kind), payload)
            rendered = self.renderer.render(draft, self._intel())
        except (ValueError, GVAError) as exc:
            return json.dumps({"ok": False, "error": str(exc)[:500]})
        result = RuleValidators.for_kind(rendered.kind).validate(rendered.text)
        return json.dumps(
            {
                "ok": result.ok,
                "kind": rendered.kind,
                "text": rendered.text,
                "validation_level": result.level.name,
                "validator": result.validator,
                "messages": result.messages,
                "unavailable": result.unavailable,
                "dropped_tags": rendered.dropped_tags,
                "note": "syntax-valid does not mean the rule detects anything; test it before deploying",
            }
        )
