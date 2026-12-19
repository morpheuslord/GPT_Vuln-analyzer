"""Serves recorded responses back, so the harness runs offline and gives the same result every time."""

from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models.function import AgentInfo, FunctionModel

from evals.replay.recorder import RecordingStore, ReplayMiss, prompt_digest
from evals.replay.tags import CallScope


class ReplayModel(FunctionModel):
    """A model that only repeats what was recorded. It never touches the network.

    A changed prompt is counted in ``drift`` (and refused when ``strict``), because the recorded
    answer was given to a different question. A miss is also stored on the call scope, because
    the pipeline turns every model error into a provider failure and the runner must still see it.
    """

    def __init__(self, store: RecordingStore, strict: bool = False) -> None:
        super().__init__(self._replay, model_name="replay")
        self.store = store
        self.strict = strict
        self.drift: list[str] = []

    async def _replay(self, messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        del info  # required by FunctionModel's signature
        scope = CallScope.current()
        if scope is None:
            raise ReplayMiss("model call made outside a CallScope")
        key = scope.next_key()
        entry = self.store.entries.get(key)
        if entry is None:
            raise scope.fail(ReplayMiss(f"no recording for {key!r}"))
        if entry.prompt_digest != prompt_digest(messages):
            self.drift.append(key)
            if self.strict:
                raise scope.fail(ReplayMiss(f"prompt changed since recording for {key!r}"))
        return entry.to_response()
