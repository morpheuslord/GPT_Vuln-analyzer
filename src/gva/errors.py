"""Errors GVA raises on purpose. The CLI maps each one to a clear message and exit code."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes shared by every command, and by workflow runs started from the API.

    They live here rather than in the CLI so the workflow engine can use them without
    importing the command-line app.
    """

    OK = 0
    FINDINGS = 1
    USAGE = 2
    RUNTIME = 3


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


# What a crash barrier around third-party or user-supplied code may catch: our own errors plus
# the usual failures of plugins, callbacks and I/O. Programming slips such as KeyboardInterrupt
# or SystemExit are deliberately left out.
RECOVERABLE_ERRORS: tuple[type[Exception], ...] = (
    GVAError,
    ImportError,
    OSError,
    LookupError,
    ArithmeticError,
    ValueError,
    TypeError,
    AttributeError,
    RuntimeError,
)
