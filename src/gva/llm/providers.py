"""Which LLM providers GVA knows, which of them can run, and how to build their models.

Provider keys are ``openai``, ``claude``, ``gemini`` and ``ollama``. Users may type aliases
(``gpt``, ``anthropic``, ``google``, ``local``...) or ``all``. Ollama needs no key and is
treated as low-capacity, so agents use the two-step "free text, then extract" path for it.

Owned by Foundation Task 8. ``ProviderInfo`` and the alias table are complete; the registry
raises ``NotImplementedError`` until Task 8 fills it in.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar

from pydantic import BaseModel, ConfigDict

if TYPE_CHECKING:
    from pydantic_ai.models import Model

    from gva.settings import Settings


class ProviderInfo(BaseModel):
    """Static facts about one provider."""

    model_config = ConfigDict(frozen=True)

    key: str
    label: str
    needs_key: bool
    default_model: str
    low_capacity: bool = False


class ProviderRegistry:
    """Normalises provider selections, reports which are usable and builds Pydantic AI models.

    Model IDs come from settings (``OPENAI_MODEL``, ``ANTHROPIC_MODEL``, ``GEMINI_MODEL``,
    ``OLLAMA_MODEL``) or fall back to ``ProviderInfo.default_model``. Ollama is reached
    through the OpenAI-compatible chat model at ``settings.ollama.base_url`` or
    ``http://localhost:11434/v1``.
    """

    # Words users type -> provider key. "all" is handled separately.
    ALIASES: ClassVar[dict[str, str]] = {
        "gpt": "openai",
        "chatgpt": "openai",
        "anthropic": "claude",
        "bard": "gemini",
        "google": "gemini",
        "llama": "ollama",
        "local": "ollama",
    }

    def __init__(self, settings: Settings) -> None:
        raise NotImplementedError("Task 8")

    def normalize(self, selection: str | Iterable[str]) -> list[str]:
        """Turn ``"claude, gpt"`` or ``["all"]`` into ordered, de-duplicated provider keys.

        Unknown names are dropped; ``all`` returns every provider.
        """
        raise NotImplementedError("Task 8")

    def usable(self, keys: list[str]) -> tuple[list[str], dict[str, str]]:
        """Split keys into the usable ones and a reason for each unusable one (for example a missing key)."""
        raise NotImplementedError("Task 8")

    def build_model(self, key: str) -> Model:
        """Build the Pydantic AI model for a provider. Raises ``ProviderError`` when it cannot."""
        raise NotImplementedError("Task 8")

    def info(self, key: str) -> ProviderInfo:
        """Static facts for one provider key. Unknown keys raise ``ConfigError``."""
        raise NotImplementedError("Task 8")
