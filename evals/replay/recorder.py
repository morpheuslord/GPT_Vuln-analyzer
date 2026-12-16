"""Saves every model response to a JSONL file as it happens."""

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError
from pydantic_ai.messages import ModelMessage, ModelMessagesTypeAdapter, ModelRequest, ModelResponse, UserPromptPart
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings

from evals.replay.tags import CallScope, CallTag


class RecordingError(Exception):
    """A recording is unusable or a call could not be recorded."""


class ReplayMiss(RecordingError):
    """The replay asked for a response that was never recorded."""


def prompt_digest(messages: list[ModelMessage]) -> str:
    """Short hash of the user-visible prompt text. Timestamps and run ids are left out on purpose."""
    texts: list[str] = []
    for message in messages:
        if isinstance(message, ModelRequest):
            for part in message.parts:
                if isinstance(part, UserPromptPart):
                    texts.append(part.content if isinstance(part.content, str) else repr(part.content))
    return hashlib.sha256("\x1f".join(texts).encode("utf-8", "replace")).hexdigest()[:16]


class RecordEntry(BaseModel):
    key: str
    tag: CallTag
    prompt_digest: str
    response: dict[str, Any]
    # "synthetic:<persona>" for stand-in models, "real:<model>" for paid runs.
    provenance: str

    def to_response(self) -> ModelResponse:
        return ModelMessagesTypeAdapter.validate_python([self.response])[0]  # type: ignore[return-value]


class RecordingStore:
    """All entries of one JSONL file, by key."""

    def __init__(self, entries: dict[str, RecordEntry]) -> None:
        self.entries = entries

    @classmethod
    def load(cls, path: Path) -> "RecordingStore":
        if not path.is_file():
            raise RecordingError(f"recording not found: {path}")
        entries: dict[str, RecordEntry] = {}
        with path.open(encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    entry = RecordEntry.model_validate(json.loads(line))
                except (json.JSONDecodeError, ValidationError) as err:
                    raise RecordingError(f"{path}: line {number} is not a valid recording: {err}") from err
                if entry.key in entries:
                    raise RecordingError(f"{path}: line {number} repeats key {entry.key!r}")
                entries[entry.key] = entry
        return cls(entries)

    def provenances(self) -> set[str]:
        return {e.provenance for e in self.entries.values()}

    def __len__(self) -> int:
        return len(self.entries)


class ResponseRecorder(WrapperModel):
    """Wraps any model and appends each request and response to ``path``."""

    def __init__(self, inner: Model, path: Path, provenance: str) -> None:
        super().__init__(inner)
        self.path = path
        self.provenance = provenance

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        scope = CallScope.current()
        if scope is None:
            raise RecordingError("model call made outside a CallScope, so it cannot be recorded")
        response = await self.wrapped.request(messages, model_settings, model_request_parameters)
        entry = RecordEntry(
            key=scope.next_key(),
            tag=scope.tag,
            prompt_digest=prompt_digest(messages),
            response=ModelMessagesTypeAdapter.dump_python([response], mode="json")[0],
            provenance=self.provenance,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(entry.model_dump_json() + "\n")
        return response
