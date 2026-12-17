"""Which LLM providers GVA knows, which of them can run, and how to build their models.

Provider keys are ``openai``, ``claude``, ``gemini`` and ``ollama``. Users may type aliases
(``gpt``, ``anthropic``, ``google``, ``local``...) or ``all``. Ollama needs no key and is
treated as low-capacity, so agents use the two-step "free text, then extract" path for it.

Provider SDKs are imported only when a model is built, and building a model never sends a
request, so listing or checking providers works without network access.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar

from pydantic import BaseModel, ConfigDict, SecretStr

from gva.errors import ConfigError, ProviderError

if TYPE_CHECKING:
    from pydantic_ai.models import Model

    from gva.settings import ProviderSettings, Settings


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

    # Current economical model per provider (December 2026, as listed by the installed
    # pydantic-ai); each is overridable in settings.
    PROVIDERS: ClassVar[dict[str, ProviderInfo]] = {
        "openai": ProviderInfo(key="openai", label="OpenAI", needs_key=True, default_model="gpt-6-luna"),
        "claude": ProviderInfo(
            key="claude", label="Anthropic Claude", needs_key=True, default_model="claude-haiku-5-5"
        ),
        "gemini": ProviderInfo(key="gemini", label="Google Gemini", needs_key=True, default_model="gemini-3.8-flash"),
        "ollama": ProviderInfo(
            key="ollama", label="Ollama (local)", needs_key=False, default_model="llama3", low_capacity=True
        ),
    }

    # Provider key -> the Settings field that holds its connection details.
    SETTINGS_FIELDS: ClassVar[dict[str, str]] = {
        "openai": "openai",
        "claude": "anthropic",
        "gemini": "gemini",
        "ollama": "ollama",
    }

    OLLAMA_URL: ClassVar[str] = "http://localhost:11434/v1"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def normalize(self, selection: str | Iterable[str]) -> list[str]:
        """Turn ``"claude, gpt"`` or ``["all"]`` into ordered, de-duplicated provider keys.

        Unknown names are dropped; ``all`` returns every provider.
        """
        if isinstance(selection, str):
            selection = selection.split(",")
        keys: list[str] = []
        for item in selection:
            name = item.strip().lower()
            if name == "all":
                return list(self.PROVIDERS)
            name = self.ALIASES.get(name, name)
            if name in self.PROVIDERS and name not in keys:
                keys.append(name)
        return keys

    def usable(self, keys: list[str]) -> tuple[list[str], dict[str, str]]:
        """Split keys into the usable ones and a reason for each unusable one (for example a missing key)."""
        usable: list[str] = []
        reasons: dict[str, str] = {}
        for key in keys:
            try:
                info = self.info(key)
            except ConfigError as exc:
                reasons[key] = str(exc)
                continue
            if info.needs_key and self._api_key(info) is None:
                reasons[key] = f"{info.label} is not configured (missing API key)."
            else:
                usable.append(info.key)
        return usable, reasons

    def build_model(self, key: str) -> Model:
        """Build the Pydantic AI model for a provider. Raises ``ProviderError`` when it cannot."""
        info = self.info(key)
        config = self._config(info)
        model_id = config.model or info.default_model
        api_key = self._api_key(info)
        if info.needs_key and api_key is None:
            raise ProviderError(f"{info.label} is not configured (missing API key).")
        try:
            # Past the check above only Ollama can lack a key. It ignores the value, but the client
            # wants one, and without it the OpenAI client would read OPENAI_API_KEY and send that
            # key to the Ollama server.
            return self._construct(info.key, model_id, api_key or SecretStr("ollama"), config.base_url)
        except Exception as exc:
            # SDK errors can quote the key back, so only the type of failure is passed on.
            raise ProviderError(f"Could not set up {info.label} ({type(exc).__name__}).") from None

    def redact(self, text: str) -> str:
        """``text`` with every configured secret (provider keys, geo keys, API token) replaced by ``***``.

        Provider errors raised during a run (HTTP errors, SDK messages) can quote a key back;
        pass their text through here before logging or storing it.
        """
        settings = self._settings
        keys = [self._config(info).api_key for info in self.PROVIDERS.values()]
        keys += [settings.api_token, settings.geo.geoip_api_key, settings.geo.ip2location_api_key]
        for secret in keys:
            value = secret.get_secret_value().strip() if secret is not None else ""
            # Very short values would blank out ordinary words, and no real key is that short.
            if len(value) >= 8:
                text = text.replace(value, "***")
        return text

    def info(self, key: str) -> ProviderInfo:
        """Static facts for one provider key. Unknown keys raise ``ConfigError``."""
        name = key.strip().lower()
        info = self.PROVIDERS.get(self.ALIASES.get(name, name))
        if info is None:
            raise ConfigError(f"unknown provider {key[:40]!r}; choose from {', '.join(self.PROVIDERS)}")
        return info

    def _config(self, info: ProviderInfo) -> ProviderSettings:
        config: ProviderSettings = getattr(self._settings, self.SETTINGS_FIELDS[info.key])
        return config

    def _api_key(self, info: ProviderInfo) -> SecretStr | None:
        """The provider's key (still wrapped, so it never shows in a repr), or None when it is unset or blank."""
        secret = self._config(info).api_key
        value = secret.get_secret_value().strip() if secret is not None else ""
        return SecretStr(value) if value else None

    def _construct(self, key: str, model_id: str, api_key: SecretStr, base_url: str | None) -> Model:
        """Create the model object. Imports are lazy so an absent SDK only matters when used.

        Keys are handed over as ``SecretStr``; the providers unwrap them only for the HTTP client.
        """
        if key == "openai":
            # Current GPT reasoning models need the Responses API for tools and structured output.
            from pydantic_ai.models.openai import OpenAIResponsesModel
            from pydantic_ai.providers.openai import OpenAIProvider

            return OpenAIResponsesModel(model_id, provider=OpenAIProvider(api_key=api_key, base_url=base_url))
        if key == "claude":
            from pydantic_ai.models.anthropic import AnthropicModel
            from pydantic_ai.providers.anthropic import AnthropicProvider

            return AnthropicModel(model_id, provider=AnthropicProvider(api_key=api_key, base_url=base_url))
        if key == "gemini":
            from pydantic_ai.models.google import GoogleModel
            from pydantic_ai.providers.google import GoogleProvider

            return GoogleModel(model_id, provider=GoogleProvider(api_key=api_key))
        # Ollama speaks the OpenAI chat API.
        from pydantic_ai.models.openai import OpenAIChatModel
        from pydantic_ai.providers.openai import OpenAIProvider

        provider = OpenAIProvider(base_url=base_url or self.OLLAMA_URL, api_key=api_key)
        return OpenAIChatModel(model_id, provider=provider)
