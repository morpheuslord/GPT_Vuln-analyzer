"""Saves every model response to a JSONL file as it happens."""

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, ClassVar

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


class PromptDigest:
    """Short hash of the user-visible prompt text, stable across runs.

    Timestamps and run ids are left out on purpose. ``AgentFactory.prompt`` fences the
    evidence with a fresh random tag on every call, so that tag is blanked before hashing;
    otherwise every replayed prompt would look changed.
    """

    _FENCE_TAG: ClassVar[re.Pattern[str]] = re.compile(r"(<<(?:END )?EVIDENCE |markers tagged )[0-9A-Za-z_-]+")

    @classmethod
    def of(cls, messages: list[ModelMessage]) -> str:
        texts: list[str] = []
        for message in messages:
            if isinstance(message, ModelRequest):
                for part in message.parts:
                    if isinstance(part, UserPromptPart):
                        text = part.content if isinstance(part.content, str) else repr(part.content)
                        texts.append(cls._FENCE_TAG.sub(r"\1#", text))
        return hashlib.sha256("\x1f".join(texts).encode("utf-8", "replace")).hexdigest()[:16]


def prompt_digest(messages: list[ModelMessage]) -> str:
    """The digest the recorder stores and the replay model compares."""
    return PromptDigest.of(messages)


class SecretScrubber:
    """Keeps API keys out of recordings, which are meant to be committed and shared.

    Two layers: the values of key-like environment variables present while recording, and
    the shapes of common provider keys. A recording that still matches a key shape on load
    is refused, so a hand-edited file cannot carry one in either.
    """

    REDACTED: ClassVar[str] = "[redacted-secret]"
    PATTERNS: ClassVar[tuple[re.Pattern[str], ...]] = tuple(
        re.compile(p)
        for p in (
            r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
            r"AIza[0-9A-Za-z_-]{35}",
            r"AKIA[0-9A-Z]{16}",
            r"gh[pousr]_[A-Za-z0-9]{36,}",
            r"xox[abposr]-[A-Za-z0-9-]{10,}",
            r"(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}",
        )
    )
    _ENV_NAME: ClassVar[re.Pattern[str]] = re.compile(r"(_KEY|_TOKEN|_SECRET)$", re.IGNORECASE)

    def __init__(self, extra_values: list[str] | None = None) -> None:
        found = [v for name, v in os.environ.items() if self._ENV_NAME.search(name)]
        values = {v.strip() for v in [*found, *(extra_values or [])] if len(v.strip()) >= 8}
        # Longest first, so a key that contains another key is replaced whole.
        self._values = sorted(values, key=len, reverse=True)

    def scrub(self, text: str) -> str:
        for value in self._values:
            text = text.replace(value, self.REDACTED)
        for pattern in self.PATTERNS:
            text = pattern.sub(self.REDACTED, text)
        return text

    @classmethod
    def looks_secret(cls, text: str) -> bool:
        return any(pattern.search(text) for pattern in cls.PATTERNS)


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
                if SecretScrubber.looks_secret(line):
                    raise RecordingError(f"{path}: line {number} looks like it holds an API key; refusing to use it")
                try:
                    entry = RecordEntry.model_validate(json.loads(line))
                    # A response that cannot be rebuilt is as useless as a missing one: say so now, by line.
                    entry.to_response()
                except (json.JSONDecodeError, ValidationError, ValueError, RecursionError) as err:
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
    """Wraps any model and appends each request and response to ``path``, secrets scrubbed."""

    def __init__(self, inner: Model, path: Path, provenance: str, scrubber: SecretScrubber | None = None) -> None:
        super().__init__(inner)
        self.path = path
        self.provenance = provenance
        self.scrubber = scrubber or SecretScrubber()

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
        try:
            entry = RecordEntry(
                key=scope.next_key(),
                tag=scope.tag,
                prompt_digest=prompt_digest(messages),
                response=ModelMessagesTypeAdapter.dump_python([response], mode="json")[0],
                provenance=self.provenance,
            )
            line = self.scrubber.scrub(entry.model_dump_json())
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except (OSError, ValueError) as err:
            raise scope.fail(RecordingError(f"could not write the recording to {self.path}: {err}")) from err
        return response
