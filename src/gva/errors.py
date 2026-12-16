"""Errors GVA raises on purpose. The CLI maps each one to a clear message and exit code."""


class GVAError(Exception):
    """Base class for every error GVA raises deliberately."""


class ConfigError(GVAError):
    """Settings are missing, malformed or out of range."""


class ScopeViolation(GVAError):
    """A target falls outside the declared scope and must not be touched."""


class ToolUnavailable(GVAError):
    """A tool needs something that is not installed or not reachable."""

    def __init__(self, message: str, install_hint: str | None = None) -> None:
        super().__init__(message)
        self.install_hint = install_hint


class ProviderError(GVAError):
    """An LLM provider failed: bad key, rate limit, timeout or unusable output."""


class IntelUnavailable(GVAError):
    """A threat-intel source could not be reached or has no usable data."""


class PromptRequired(GVAError):
    """Input is needed from the user but stdin is not a TTY, so we cannot ask."""
