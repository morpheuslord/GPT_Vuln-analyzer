"""Plain data the TUI passes between its views and its backend."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, SecretStr

# The one secret input GVA knows how to ask for. Tools that need a one-time code declare an
# input field with this name, and workflows take it as an input key of the same name.
MFA_FIELD = "mfa_token"


class FieldInfo(BaseModel):
    """One input a tool or workflow takes.

    ``secret`` fields (the MFA code) are never shown as a plain form field; the launcher asks
    for them in a masked prompt when the run starts.
    """

    name: str
    required: bool = False
    primary: bool = False
    description: str = ""
    secret: bool = False


class ToolInfo(BaseModel):
    """A tool as the launcher lists it. ``status`` is ``"ok"`` or the reason it cannot run."""

    name: str
    summary: str = ""
    tier: str = "passive"
    status: str = "ok"
    fields: list[FieldInfo] = Field(default_factory=list)

    @property
    def available(self) -> bool:
        return self.status == "ok"

    @property
    def mfa_field(self) -> FieldInfo | None:
        """The MFA input this tool declares, if it has one."""
        return next((f for f in self.fields if f.name == MFA_FIELD), None)


class WorkflowInfo(BaseModel):
    """A workflow file the launcher can run."""

    name: str
    path: Path
    description: str = ""


class LaunchRequest(BaseModel):
    """What the user asked to run.

    ``mfa_token`` is the code typed into the masked prompt. It stays a ``SecretStr`` all the
    way to the tool, is left out of every dump of the request, and is never written anywhere.
    """

    kind: Literal["tool", "workflow"]
    name: str
    inputs: dict[str, str] = Field(default_factory=dict)
    scope_path: Path | None = None
    allow_intrusive: bool = False
    llm_mode: str | None = None
    providers: list[str] = Field(default_factory=list)
    workflow_path: Path | None = None
    mfa_token: SecretStr | None = Field(default=None, exclude=True)

    def with_mfa(self, token: SecretStr | None) -> LaunchRequest:
        """A copy of this request carrying the MFA code (or none)."""
        return self.model_copy(update={"mfa_token": token})

    def redact(self, text: str) -> str:
        """Hide the MFA code in text that is about to be shown, in case a tool echoed it."""
        if self.mfa_token is not None:
            secret = self.mfa_token.get_secret_value()
            if secret:
                text = text.replace(secret, "[redacted]")
        return text


class ScopeVerdict(BaseModel):
    """The answer to "is this target in scope?"."""

    target: str
    allowed: bool
    detail: str = ""


class SnapshotAge(BaseModel):
    """How old an intel snapshot is. ``age_days`` is ``None`` when nothing was downloaded."""

    name: str
    age_days: float | None
    stale: bool = False
