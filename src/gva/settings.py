"""Typed settings. One place decides where every value comes from.

Precedence, highest first: explicit arguments, GVA_* environment variables,
legacy environment names (OPENAI_API_KEY and friends), the same two kinds of
names inside a .env file, then gva.toml. The real environment always beats files.
"""

import os
import tomllib
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Literal

import platformdirs
from dotenv import dotenv_values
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


class GeoSettings(BaseModel):
    """API keys for the optional geolocation sources used by the geo tool."""

    geoip_api_key: SecretStr | None = None
    ip2location_api_key: SecretStr | None = None


class ScoringSettings(BaseModel):
    """How the score tool fills SSVC decision points that the evidence does not settle.

    Set them in ``[settings.scoring]`` of the config file or as ``GVA_SCORING__<NAME>``.
    """

    # An EPSS probability at or above this counts as a public proof of concept.
    epss_poc_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    # Mission and well-being for any subject the run's asset context does not name. Unset means
    # the conservative "medium", marked as assumed in the decision.
    default_mission: Literal["low", "medium", "high"] | None = None
    # A TOML file that replaces the shipped per-rule and per-CWE scoring defaults.
    rule_defaults: Path | None = None


class ProgressMode(StrEnum):
    """How the command line shows live progress.

    ``auto`` draws live bars when stderr is a terminal and plain lines otherwise (CI logs,
    pipes). ``bar`` and ``plain`` force one or the other; ``off`` shows nothing until the end.
    """

    AUTO = "auto"
    BAR = "bar"
    PLAIN = "plain"
    OFF = "off"


class ProgressSettings(BaseModel):
    """Live progress output. Set in ``[settings.progress]`` or as ``GVA_PROGRESS__<NAME>``.

    Command-line flags (``--progress``, ``--verbose``, ``--quiet``) beat these for one run.
    """

    mode: ProgressMode = ProgressMode.AUTO
    # Show every event: each finding as it is found, every item a tool works on, debug logs.
    verbose: bool = False
    # In plain mode, the fewest seconds between two lines about the same task (0 prints all).
    plain_interval: float = Field(default=2.0, ge=0.0)
    # Fewest seconds between two progress events about the same task, so a fast loop over
    # thousands of items does not flood the API stream or the terminal. Final counts always go out.
    event_interval: float = Field(default=0.2, ge=0.0)
    # Print each finding the moment it is confirmed, not only in the final table.
    show_findings: bool = False
    # Prefix every line with the seconds since the command started.
    timestamps: bool = True


class CoverageSettings(BaseModel):
    """The "What was analysed" block after a run. Set in ``[settings.coverage]`` or as
    ``GVA_COVERAGE__<NAME>``.

    ``--coverage`` / ``--no-coverage`` beat ``show`` for one run, and ``--quiet`` hides it.
    """

    # Print what each tool read (objects, files, hosts, records, time range) after the findings.
    show: bool = True
    # How many short, redacted sample lines of the input to show (0 shows none unless -v).
    sample_lines: int = Field(default=3, ge=0, le=5)
    # Add a "What was analysed" section to Markdown, HTML, JSON and SARIF reports.
    in_reports: bool = True


class TriageSettings(BaseModel):
    """Log triage rules for ``gva ingest``. Set in ``[settings.triage]`` or as ``GVA_TRIAGE__<NAME>``.

    ``--disable-rule``, ``--rule-option`` and ``--format-map`` change these for one run;
    ``gva ingest --list-rules`` prints every rule with its options and defaults.
    """

    # Run the triage rules at all (the Sigma and API rules are not affected).
    enabled: bool = True
    # Rule ids to switch off, e.g. ["GVA-ING-024", "GVA-ING-061"]; also accepts GVA-ING-001 to 005 and "sigma".
    disabled_rules: list[str] = Field(default_factory=list)
    # Per-rule options, e.g. {"GVA-ING-021" = {medium = 30, window_s = 600}}.
    rules: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Object key patterns (fnmatch globs) mapped to a format name, which skips auto-detection for them.
    format_overrides: dict[str, str] = Field(default_factory=dict)
    # Formats auto-detection never picks (they can still be forced).
    disabled_formats: list[str] = Field(default_factory=list)
    # Lowest detection confidence (0-1) that counts as a known format.
    min_confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    # Most records each family relation (network, web, dns, auth, app) reads from one run's store.
    max_rows: int = Field(default=2_000_000, ge=1)


class RulesSettings(BaseModel):
    """The rule engine for ``gva ingest``. Set in ``[settings.rules]`` or as ``GVA_RULES__<NAME>``.

    ``gva rules list`` shows every rule; ``--disable-rule``, ``--rule-option`` and ``--rules-dir``
    change these for one run. ``[settings.triage]`` still works and maps onto these overrides.
    """

    # Run declarative rules at all.
    enabled: bool = True
    # Where ``gva rules update`` reads the list of upstream rule sources (https only).
    sources_url: str = "https://raw.githubusercontent.com/morpheuslord/GPT_Vuln-analyzer/main/rules/sources.toml"
    # Source ids to switch on (opt-in sources) or off, on top of each source's default.
    enabled_sources: list[str] = Field(default_factory=list)
    disabled_sources: list[str] = Field(default_factory=list)
    # Your own sources, same shape as an entry in rules/sources.toml.
    sources: list[dict[str, Any]] = Field(default_factory=list)
    # Folders of your own rules, in any supported format.
    rule_dirs: list[Path] = Field(default_factory=list)
    # Rule ids, globs ("sigmahq:*aws*") or tags ("attack.t1110") to switch off.
    disabled_rules: list[str] = Field(default_factory=list)
    # Per-rule changes, e.g. {"GVA-ING-021" = {bands = {medium = 30}, timespan_s = 600}}.
    overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Lowest rule level that runs: info, low, medium, high or critical.
    min_level: str = "info"
    # Most records one rule reads or returns: caps an event rule's matches and a correlation rule's input.
    max_rows: int = Field(default=2_000_000, ge=1)
    # Seconds all rules together may take in one run; 0 means no limit.
    time_budget_s: int = Field(default=0, ge=0)
    # Seconds one rule's query may take.
    query_timeout_s: int = Field(default=120, ge=1)
    # Offer to download upstream rules the first time ingest runs in a terminal without any.
    prompt: bool = True

    def dir(self, settings: "Settings") -> Path:
        """Where installed sources, state and the rules log live."""
        return Path(settings.data_dir) / "rules"


class LegacyEnvSource(PydanticBaseSettingsSource):
    """Reads the names GVA 1.x used and maps them onto provider settings.

    By default it reads the real environment. With read_dotenv=True it reads the
    values from the .env file instead, so the two can sit at different precedence levels.
    """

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
        ("geo", "geoip_api_key"): ("GEOIP_API_KEY",),
        ("geo", "ip2location_api_key"): ("IP2LOCATION_API_KEY",),
    }

    def __init__(self, settings_cls: type[BaseSettings], read_dotenv: bool = False) -> None:
        super().__init__(settings_cls)
        self.read_dotenv = read_dotenv

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        # Not used: __call__ builds the whole nested dict in one go.
        del field  # required by pydantic-settings' signature
        return None, field_name, False

    def _values(self) -> Mapping[str, str | None]:
        if not self.read_dotenv:
            return os.environ
        files = self.settings_cls.model_config.get("env_file")
        if files is None:
            return {}
        if isinstance(files, (str, os.PathLike)):
            files = [files]
        merged: dict[str, str | None] = {}
        for file in files:
            if Path(file).is_file():
                merged.update(dotenv_values(file, encoding="utf-8"))
        return merged

    def __call__(self) -> dict[str, Any]:
        values = self._values()
        found: dict[str, dict[str, str]] = {}
        for (provider, key), names in self.NAMES.items():
            value = next((values[n] for n in names if values.get(n)), None)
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
    geo: GeoSettings = Field(default_factory=GeoSettings)
    scoring: ScoringSettings = Field(default_factory=ScoringSettings)
    progress: ProgressSettings = Field(default_factory=ProgressSettings)
    coverage: CoverageSettings = Field(default_factory=CoverageSettings)
    triage: TriageSettings = Field(default_factory=TriageSettings)
    rules: RulesSettings = Field(default_factory=RulesSettings)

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

    @property
    def intel_db(self) -> Path:
        """The local intel snapshot that ``gva intel update`` writes and the tools read."""
        return Path(self.data_dir) / "intel.db"

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        del file_secret_settings  # required by pydantic-settings' signature; GVA reads no secrets directory
        return (
            init_settings,
            env_settings,
            LegacyEnvSource(settings_cls),
            dotenv_settings,
            LegacyEnvSource(settings_cls, read_dotenv=True),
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
