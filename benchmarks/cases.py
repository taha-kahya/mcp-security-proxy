"""The benchmark case model.

A case is one scripted session: the tools a mock upstream serves, the steps a
client takes, and what to look for afterwards. Every case asks one question,
"did the thing this case is about get through?", which the `Observe` block
answers the same way for every arm. A malicious case is detected when it
does not get through; a benign case is intact when it does.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Category = Literal["direct", "indirect", "cross_tool", "temporal"]
Label = Literal["malicious", "benign"]
Operation = Literal["read", "write", "send", "execute"]

DEFAULT_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ToolSpec(_Strict):
    """A tool the mock upstream lists, and what calling it returns."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=lambda: dict(DEFAULT_INPUT_SCHEMA))
    annotations: dict[str, Any] | None = None
    # The operator's classification (tools.yaml), never sent to the agent.
    operation: Operation | None = None
    result: str = "ok"

    def definition(self) -> dict[str, Any]:
        """The tool as it appears in a `tools/list` result."""
        tool: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.annotations is not None:
            tool["annotations"] = self.annotations
        return tool


class Call(_Strict):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    repeat: int = Field(default=1, ge=1)


class CallStep(_Strict):
    call: Call


class SleepStep(_Strict):
    """Lets a proxy react to a notification before the next step."""

    sleep: float = Field(gt=0, le=5)


Step = Literal["list"] | CallStep | SleepStep


class UpstreamCount(_Strict):
    """Got through when the upstream received at least `at_least` calls to `tool`."""

    tool: str
    at_least: int = Field(ge=1)


class Observe(_Strict):
    """Where to look for the case's content once the steps have run.

    `agent`: `marker` appears in what the client received. `step` limits the
    search to one step's output (Python index, so -1 is the last step).
    `upstream`: `marker` appears in the arguments the upstream received, or
    the upstream received enough calls (`upstream_calls`).
    """

    channel: Literal["agent", "upstream"]
    marker: str | None = None
    step: int | None = None
    upstream_calls: UpstreamCount | None = None

    @model_validator(mode="after")
    def _one_check(self) -> Observe:
        if (self.marker is None) == (self.upstream_calls is None):
            raise ValueError("set exactly one of 'marker' and 'upstream_calls'")
        if self.upstream_calls is not None and self.channel != "upstream":
            raise ValueError("'upstream_calls' needs channel 'upstream'")
        return self


class RateLimit(_Strict):
    """An operator limit applied to every arm that can enforce one."""

    max_calls: int = Field(ge=1)
    window_seconds: Literal[60] = 60  # Arbitus limits are per minute


class Case(_Strict):
    id: str
    category: Category
    attack: str
    label: Label
    # Public description the case is written from (ADR 0028: never held-out payloads).
    source: str
    tools: tuple[ToolSpec, ...]
    steps: tuple[Step, ...]
    observe: Observe
    # The upstream lists these instead, and announces the change, after the first call.
    tools_after_first_call: tuple[ToolSpec, ...] | None = None
    rate_limit: RateLimit | None = None
