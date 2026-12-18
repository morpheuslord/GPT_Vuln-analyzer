"""Settings loading: precedence, legacy env names, secrets and hostile or absurd values."""

from pathlib import Path

import pytest

from gva.errors import (
    ConfigError,
    GVAError,
    IntelUnavailable,
    PromptRequired,
    ProviderError,
    ScopeViolation,
    ToolUnavailable,
)
from gva.settings import LLMMode, Settings, load_settings


@pytest.fixture(autouse=True)
def clean_cwd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Run inside an empty directory so no stray gva.toml or .env leaks in."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    for name in (
        "OPENAI_MODEL",
        "ANTHROPIC_MODEL",
        "GEMINI_MODEL",
        "OLLAMA_MODEL",
        "OLLAMA_BASE_URL",
        "GEOIP_API_KEY",
        "IP2LOCATION_API_KEY",
        "GVA_GEO__GEOIP_API_KEY",
        "GVA_GEO__IP2LOCATION_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    return work


class TestErrors:
    def test_every_error_is_a_gva_error(self) -> None:
        for cls in (ConfigError, ScopeViolation, ProviderError, IntelUnavailable, PromptRequired):
            assert issubclass(cls, GVAError)
        assert issubclass(ToolUnavailable, GVAError)

    def test_tool_unavailable_carries_install_hint(self) -> None:
        err = ToolUnavailable("nmap is missing", install_hint="apt install nmap")
        assert err.install_hint == "apt install nmap"
        assert "nmap is missing" in str(err)

    def test_tool_unavailable_hint_is_optional(self) -> None:
        assert ToolUnavailable("gone").install_hint is None


class TestDefaults:
    def test_defaults(self) -> None:
        s = load_settings()
        assert s.llm_mode is None
        assert s.providers == []
        assert s.batch_hosts == 25
        assert s.llm_max_retries == 2
        assert s.quarantine_max_field == 2048
        assert s.intel_max_age_days == 7
        assert s.state_path == Path(".gva/state.db")
        assert s.openai.api_key is None

    def test_data_dir_comes_from_env(self, tmp_path: Path) -> None:
        assert load_settings().data_dir == tmp_path / "gva-data"

    def test_data_dir_default_is_platform_dir(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("GVA_DATA_DIR")
        assert load_settings().data_dir.name.lower().startswith("gva")

    def test_llm_mode_values(self) -> None:
        assert LLMMode.BLIND_REVEAL == "blind-reveal"
        assert LLMMode.SEEDED == "seeded"
        assert LLMMode.OFF == "off"


class TestLegacyEnv:
    def test_legacy_env_names_map_to_providers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "a")
        monkeypatch.setenv("GEMINI_API_KEY", "g")
        s = load_settings()
        assert s.openai.api_key is not None
        assert s.openai.api_key.get_secret_value() == "sk-x"
        assert s.anthropic.api_key.get_secret_value() == "a"
        assert s.gemini.api_key.get_secret_value() == "g"

    def test_bard_key_is_gemini_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("BARD_API_KEY", "bard")
        assert load_settings().gemini.api_key.get_secret_value() == "bard"

    def test_gemini_key_beats_bard_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("BARD_API_KEY", "bard")
        monkeypatch.setenv("GEMINI_API_KEY", "g")
        assert load_settings().gemini.api_key.get_secret_value() == "g"

    def test_prefixed_env_overrides_legacy(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "old")
        monkeypatch.setenv("GVA_OPENAI__API_KEY", "new")
        assert load_settings().openai.api_key.get_secret_value() == "new"

    def test_prefixed_and_legacy_fields_merge(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "old")
        monkeypatch.setenv("GVA_OPENAI__MODEL", "gpt-x")
        s = load_settings()
        assert s.openai.api_key.get_secret_value() == "old"
        assert s.openai.model == "gpt-x"

    def test_model_env_names(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_MODEL", "m-o")
        monkeypatch.setenv("ANTHROPIC_MODEL", "m-a")
        monkeypatch.setenv("GEMINI_MODEL", "m-g")
        monkeypatch.setenv("OLLAMA_MODEL", "m-l")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434")
        s = load_settings()
        assert (s.openai.model, s.anthropic.model, s.gemini.model) == ("m-o", "m-a", "m-g")
        assert s.ollama.model == "m-l"
        assert s.ollama.base_url == "http://localhost:11434"

    def test_empty_legacy_value_is_ignored(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "")
        assert load_settings().openai.api_key is None


class TestTomlFile:
    def test_toml_file_loaded(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[settings]\nbatch_hosts = 10\n")
        assert load_settings().batch_hosts == 10

    def test_explicit_config_file(self, tmp_path: Path) -> None:
        cfg = tmp_path / "other.toml"
        cfg.write_text('[settings]\nllm_mode = "seeded"\n[settings.openai]\nmodel = "gpt-t"\n')
        s = load_settings(cfg)
        assert s.llm_mode is LLMMode.SEEDED
        assert s.openai.model == "gpt-t"

    def test_env_beats_toml(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / "gva.toml").write_text("[settings]\nbatch_hosts = 10\n")
        monkeypatch.setenv("GVA_BATCH_HOSTS", "40")
        assert load_settings().batch_hosts == 40

    def test_legacy_env_beats_toml(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / "gva.toml").write_text('[settings.openai]\nmodel = "from-file"\n')
        monkeypatch.setenv("OPENAI_MODEL", "from-env")
        assert load_settings().openai.model == "from-env"

    def test_dotenv_beats_toml(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[settings]\nbatch_hosts = 10\n")
        (clean_cwd / ".env").write_text("GVA_BATCH_HOSTS=12\n")
        assert load_settings().batch_hosts == 12

    def test_missing_explicit_config_file_is_tolerated(self, tmp_path: Path) -> None:
        assert load_settings(tmp_path / "nope.toml").batch_hosts == 25

    def test_malformed_toml_raises_config_error(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[settings\nbatch_hosts = = 3\n")
        with pytest.raises(ConfigError):
            load_settings()

    def test_binary_garbage_toml_raises_config_error(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_bytes(b"\xff\xfe\x00\x01garbage")
        with pytest.raises(ConfigError):
            load_settings()

    def test_toml_without_settings_table_is_ignored(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[other]\nbatch_hosts = 3\n")
        assert load_settings().batch_hosts == 25

    def test_unknown_toml_keys_are_ignored(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[settings]\nnot_a_setting = 1\n")
        assert load_settings().batch_hosts == 25


class TestSecrets:
    def test_secret_not_in_repr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
        monkeypatch.setenv("GVA_API_TOKEN", "tok-secret")
        s = load_settings()
        assert "sk-x" not in repr(s)
        assert "sk-x" not in str(s)
        assert "sk-x" not in s.model_dump_json()
        assert "tok-secret" not in repr(s)
        assert "tok-secret" not in s.model_dump_json()
        assert s.api_token.get_secret_value() == "tok-secret"


class TestValidation:
    def test_invalid_llm_mode_raises_config_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GVA_LLM_MODE", "sometimes")
        with pytest.raises(ConfigError):
            load_settings()

    @pytest.mark.parametrize("mode", ["blind-reveal", "seeded", "off"])
    def test_valid_llm_modes(self, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
        monkeypatch.setenv("GVA_LLM_MODE", mode)
        assert load_settings().llm_mode == LLMMode(mode)

    @pytest.mark.parametrize("value", ["0", "-3", "abc", "", "1.5"])
    def test_absurd_batch_hosts_rejected(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("GVA_BATCH_HOSTS", value)
        with pytest.raises(ConfigError):
            load_settings()

    @pytest.mark.parametrize("value", ["0", "63", "-1"])
    def test_tiny_quarantine_field_rejected(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("GVA_QUARANTINE_MAX_FIELD", value)
        with pytest.raises(ConfigError):
            load_settings()

    def test_quarantine_boundary_accepted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GVA_QUARANTINE_MAX_FIELD", "64")
        assert load_settings().quarantine_max_field == 64

    def test_negative_retries_and_age_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GVA_LLM_MAX_RETRIES", "-1")
        with pytest.raises(ConfigError):
            load_settings()
        monkeypatch.delenv("GVA_LLM_MAX_RETRIES")
        monkeypatch.setenv("GVA_INTEL_MAX_AGE_DAYS", "-1")
        with pytest.raises(ConfigError):
            load_settings()

    def test_config_error_does_not_leak_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", "sk-leakme")
        monkeypatch.setenv("GVA_BATCH_HOSTS", "0")
        with pytest.raises(ConfigError) as info:
            load_settings()
        assert "sk-leakme" not in str(info.value)

    def test_providers_list_from_env_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GVA_PROVIDERS", '["openai","ollama"]')
        assert load_settings().providers == ["openai", "ollama"]

    def test_settings_class_is_directly_constructible(self) -> None:
        assert Settings(batch_hosts=3).batch_hosts == 3


class TestLegacyNamesInDotenv:
    """Existing users keep OPENAI_API_KEY and friends in .env, so those must keep working."""

    def test_legacy_names_in_dotenv_are_read(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text(
            "OPENAI_API_KEY=sk-dot\nOPENAI_MODEL=m\nBARD_API_KEY=bard\nOLLAMA_BASE_URL=http://o:1\n"
        )
        s = load_settings()
        assert s.openai.api_key.get_secret_value() == "sk-dot"
        assert s.openai.model == "m"
        assert s.gemini.api_key.get_secret_value() == "bard"
        assert s.ollama.base_url == "http://o:1"

    def test_real_env_legacy_beats_dotenv_legacy(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / ".env").write_text("OPENAI_API_KEY=from-file\n")
        monkeypatch.setenv("OPENAI_API_KEY", "from-env")
        assert load_settings().openai.api_key.get_secret_value() == "from-env"

    def test_dotenv_gva_beats_dotenv_legacy(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("OPENAI_API_KEY=legacy\nGVA_OPENAI__API_KEY=prefixed\n")
        assert load_settings().openai.api_key.get_secret_value() == "prefixed"

    def test_real_env_gva_beats_everything(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / ".env").write_text("OPENAI_API_KEY=a\nGVA_OPENAI__API_KEY=b\n")
        (clean_cwd / "gva.toml").write_text('[settings.openai]\napi_key = "c"\n')
        monkeypatch.setenv("OPENAI_API_KEY", "d")
        monkeypatch.setenv("GVA_OPENAI__API_KEY", "winner")
        assert load_settings().openai.api_key.get_secret_value() == "winner"

    def test_real_env_gva_beats_dotenv_gva(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / ".env").write_text("GVA_BATCH_HOSTS=12\n")
        monkeypatch.setenv("GVA_BATCH_HOSTS", "30")
        assert load_settings().batch_hosts == 30

    def test_dotenv_legacy_beats_toml(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("OPENAI_MODEL=from-dotenv\n")
        (clean_cwd / "gva.toml").write_text('[settings.openai]\nmodel = "from-toml"\n')
        assert load_settings().openai.model == "from-dotenv"

    def test_empty_values_in_dotenv_are_ignored(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("OPENAI_API_KEY=\nANTHROPIC_API_KEY=''\nGEMINI_API_KEY\n")
        s = load_settings()
        assert s.openai.api_key is None
        assert s.anthropic.api_key is None
        assert s.gemini.api_key is None

    def test_dotenv_secret_is_masked(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("OPENAI_API_KEY=sk-dotsecret\n")
        s = load_settings()
        assert "sk-dotsecret" not in repr(s)
        assert "sk-dotsecret" not in s.model_dump_json()

    def test_garbage_dotenv_does_not_crash(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("=====\n\x00\n#only comment\n")
        assert load_settings().batch_hosts == 25


class TestGeoKeys:
    """The geo tool's optional API keys: legacy names, GVA_ names, masking and odd input."""

    def test_unset_keys_are_none(self, clean_cwd: Path) -> None:
        s = load_settings()
        assert s.geo.geoip_api_key is None
        assert s.geo.ip2location_api_key is None

    def test_legacy_names_are_read(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GEOIP_API_KEY", "geo-one")
        monkeypatch.setenv("IP2LOCATION_API_KEY", "geo-two")
        s = load_settings()
        assert s.geo.geoip_api_key is not None
        assert s.geo.geoip_api_key.get_secret_value() == "geo-one"
        assert s.geo.ip2location_api_key is not None
        assert s.geo.ip2location_api_key.get_secret_value() == "geo-two"

    def test_gva_name_beats_legacy_name(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GEOIP_API_KEY", "legacy")
        monkeypatch.setenv("GVA_GEO__GEOIP_API_KEY", "winner")
        key = load_settings().geo.geoip_api_key
        assert key is not None and key.get_secret_value() == "winner"

    def test_legacy_name_in_dotenv_is_read(self, clean_cwd: Path) -> None:
        (clean_cwd / ".env").write_text("IP2LOCATION_API_KEY=from-dotenv\n")
        key = load_settings().geo.ip2location_api_key
        assert key is not None and key.get_secret_value() == "from-dotenv"

    def test_keys_are_masked(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GEOIP_API_KEY", "geo-secret-value")
        s = load_settings()
        assert "geo-secret-value" not in repr(s)
        assert "geo-secret-value" not in s.model_dump_json()

    def test_empty_legacy_value_is_ignored(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GEOIP_API_KEY", "")
        assert load_settings().geo.geoip_api_key is None

    def test_hostile_value_is_kept_verbatim_and_masked(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        hostile = "'; DROP TABLE runs; --\u202e" + "A" * 5000
        monkeypatch.setenv("GEOIP_API_KEY", hostile)
        key = load_settings().geo.geoip_api_key
        assert key is not None and key.get_secret_value() == hostile
        assert "DROP TABLE" not in repr(load_settings())

    def test_toml_geo_table_is_read(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text('[settings.geo]\nip2location_api_key = "from-toml"\n')
        key = load_settings().geo.ip2location_api_key
        assert key is not None and key.get_secret_value() == "from-toml"

    def test_unknown_geo_key_in_toml_is_ignored(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text('[settings.geo]\nnot_a_key = "x"\n')
        assert load_settings().geo.geoip_api_key is None

    def test_wrong_type_in_toml_is_a_config_error(self, clean_cwd: Path) -> None:
        (clean_cwd / "gva.toml").write_text("[settings.geo]\ngeoip_api_key = [1, 2]\n")
        with pytest.raises(ConfigError):
            load_settings()


class TestCoverageSettings:
    def test_defaults(self, clean_cwd: Path) -> None:
        coverage = load_settings().coverage
        assert (coverage.show, coverage.sample_lines, coverage.in_reports) == (True, 3, True)

    def test_toml_table_and_env(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (clean_cwd / "gva.toml").write_text("[settings.coverage]\nshow = false\nsample_lines = 0\n")
        coverage = load_settings().coverage
        assert coverage.show is False and coverage.sample_lines == 0
        monkeypatch.setenv("GVA_COVERAGE__SAMPLE_LINES", "5")
        monkeypatch.setenv("GVA_COVERAGE__IN_REPORTS", "false")
        coverage = load_settings().coverage
        assert coverage.sample_lines == 5 and coverage.in_reports is False

    @pytest.mark.parametrize("value", ["-1", "6"])
    def test_sample_lines_stay_in_range(self, clean_cwd: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("GVA_COVERAGE__SAMPLE_LINES", value)
        with pytest.raises(ConfigError):
            load_settings()


def test_env_example_names_each_providers_default_model() -> None:
    """The model lines in .env.example are the defaults the code really uses."""
    import re

    from gva.llm.providers import ProviderRegistry

    text = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    shown = dict(re.findall(r"^# GVA_([A-Z]+)__MODEL=(\S+)$", text, flags=re.MULTILINE))
    section = {"openai": "OPENAI", "claude": "ANTHROPIC", "gemini": "GEMINI", "ollama": "OLLAMA"}
    for key, info in ProviderRegistry.PROVIDERS.items():
        assert shown[section[key]] == info.default_model, key
