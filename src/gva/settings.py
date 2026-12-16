"""Typed settings. One place decides where every value comes from.

Precedence, highest first: explicit arguments, GVA_* environment variables,
legacy environment names (OPENAI_API_KEY and friends), a .env file, then gva.toml.
"""

import os
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar

import platformdirs
from pydantic import BaseModel, Field, SecretStr, ValidationError
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

from gva.errors import ConfigError

DEFAULT_CONFIG_FILE = Path("gva.toml")


class LLMMode(StrEnum):
    """How the LLM takes part in a scan."""

    BLIND_REVEAL = "blind-reveal"
    SEEDED = "seeded"
    OFF = "off"


class ProviderSettings(BaseModel):
    """Connection details for one LLM provider."""

    api_key: SecretStr | None = None
    model: str | None = None
    base_url: str | None = None


class LegacyEnvSource(PydanticBaseSettingsSource):
    """Reads the environment names GVA 2.x used and maps them onto provider settings."""

    # (provider, field) -> env names to try, first non-empty one wins
    NAMES: ClassVar[dict[tuple[str, str], tuple[str, ...]]] = {
        ("openai", "api_key"): ("OPENAI_API_KEY",),
        ("openai", "model"): ("OPENAI_MODEL",),
        ("anthropic", "api_key"): ("ANTHROPIC_API_KEY",),
        ("anthropic", "model"): ("ANTHROPIC_MODEL",),
        ("gemini", "api_key"): ("GEMINI_API_KEY", "BARD_API_KEY"),
        ("gemini", "model"): ("GEMINI_MODEL",),
        ("ollama", "model"): ("OLLAMA_MODEL",),
        ("ollama", "base_url"): ("OLLAMA_BASE_URL",),
    }

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        # Not used: __call__ builds the whole nested dict in one go.
        return None, field_name, False

    def __call__(self) -> dict[str, Any]:
        found: dict[str, dict[str, str]] = {}
        for (provider, key), names in self.NAMES.items():
            value = next((os.environ[n] for n in names if os.environ.get(n)), None)
            if value is not None:
                found.setdefault(provider, {})[key] = value
        return found


class SettingsTableSource(TomlConfigSettingsSource):
    """Reads the [settings] table of the TOML file; a file without that table is fine."""

    def _read_files(self, files: Any, deep_merge: bool = False) -> dict[str, Any]:
        data = super()._read_files(files, deep_merge=deep_merge)
        table = data.get("settings", {})
        return table if isinstance(table, dict) else {}


class Settings(BaseSettings):
    """Everything configurable in GVA."""

    model_config = SettingsConfigDict(
        env_prefix="GVA_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        toml_file=DEFAULT_CONFIG_FILE,
        extra="ignore",
    )

    openai: ProviderSettings = Field(default_factory=ProviderSettings)
    anthropic: ProviderSettings = Field(default_factory=ProviderSettings)
    gemini: ProviderSettings = Field(default_factory=ProviderSettings)
    ollama: ProviderSettings = Field(default_factory=ProviderSettings)

    # None means auto: blind-reveal if any provider is usable, otherwise off.
    llm_mode: LLMMode | None = None
    providers: list[str] = Field(default_factory=list)

    data_dir: Path = Field(default_factory=lambda: Path(platformdirs.user_data_dir("gva")))
    state_path: Path = Path(".gva/state.db")
    api_token: SecretStr | None = None

    intel_max_age_days: int = Field(default=7, ge=0)
    batch_hosts: int = Field(default=25, ge=1)
    llm_max_retries: int = Field(default=2, ge=0)
    quarantine_max_field: int = Field(default=2048, ge=64)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            LegacyEnvSource(settings_cls),
            dotenv_settings,
            SettingsTableSource(settings_cls),
        )


def load_settings(config_file: Path | None = None) -> Settings:
    """Build Settings, turning any bad input into a ConfigError without echoing values."""
    cls: type[Settings] = Settings
    if config_file is not None:
        cls = type(
            "FileSettings",
            (Settings,),
            {"model_config": SettingsConfigDict(toml_file=config_file)},
        )
    try:
        return cls()
    except ValidationError as exc:
        # Only location and message: the raw input could be a secret.
        problems = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors())
        raise ConfigError(f"Invalid settings: {problems}") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Could not read the config file: {exc}") from exc
