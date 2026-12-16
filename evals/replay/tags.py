"""Labels for model calls, so a recording can be found again by what the call was for."""
# ruff: noqa: E501

from contextvars import ContextVar, Token
from types import TracebackType

from pydantic import BaseModel


class CallTag(BaseModel, frozen=True):
    fixture_id: str
    condition: str
    stage: str  # "blind", "reveal", "seeded" or "judge"
    trial: int

    @property
    def key(self) -> str:
        return f"{self.fixture_id}|{self.condition}|{self.stage}|{self.trial}"


class CallScope:
    """Marks every model request made inside the ``with`` block as belonging to one tag.

    A single agent run can make more than one request (output retries), so each request
    gets its own numbered key under the tag.
    """

    _current: ContextVar["CallScope | None"] = ContextVar("gva_eval_call_scope", default=None)

    def __init__(self, tag: CallTag) -> None:
        self.tag = tag
        self._calls = 0
        self._token: Token[CallScope | None] | None = None

    def next_key(self) -> str:
        key = f"{self.tag.key}#{self._calls}"
        self._calls += 1
        return key

    def __enter__(self) -> "CallScope":
        self._token = self._current.set(self)
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        if self._token is not None:
            self._current.reset(self._token)

    @classmethod
    def current(cls) -> "CallScope | None":
        return cls._current.get()
