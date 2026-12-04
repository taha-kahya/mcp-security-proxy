"""The State contract: scoped, versioned records and logs with atomic updates.

Everything lives under a `Scope` (which service or defense owns it, for
which principal and task). A record is one value under a key; a log is an
ordered list of entries under a name, appended to and updated by position,
so a write costs the same however long the log is (ADR 0029). Each write
bumps the record's or log's version. Updates are optimistic: a write names
the version it was based on and is applied only if that is still the stored
version. `apply` commits several writes all-or-nothing, for decisions that
touch more than one record or log.

Values and entries must be JSON-serializable. Reads return frozen values.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from mcp_security_proxy.sdk import VersionedValue, freeze


class StateUnavailableError(Exception):
    """The storage backend failed; callers must fail closed."""


class StateInUseError(StateUnavailableError):
    """Another process holds the state. Two writers would make their own
    per-task locks, so each could decide on a snapshot the other is about
    to change (for example, both letting a call through a budget)."""


@dataclass(frozen=True)
class Scope:
    """`owner` is `history`, `defense:<id>`, or another service's name."""

    owner: str
    principal_id: str
    task_id: str


@dataclass(frozen=True)
class TaskRef:
    """The isolation boundary operational state is kept under."""

    principal_id: str
    task_id: str

    def scope(self, owner: str) -> Scope:
        return Scope(owner, self.principal_id, self.task_id)


@dataclass(frozen=True)
class Change:
    """Write `value` to `key`, if its stored version is still `expected_version`
    (0 to create a key that must not exist yet)."""

    scope: Scope
    key: str
    expected_version: int
    value: Any

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", freeze(self.value))


@dataclass(frozen=True)
class Deletion:
    """Remove `key`, if its stored version is still `expected_version`."""

    scope: Scope
    key: str
    expected_version: int


@dataclass(frozen=True)
class LogChange:
    """Append `append` to the log `log` and overwrite the entries at the
    positions in `replace`, if the log's version is still `expected_version`
    (0 for a log that does not exist yet). Bumps the version by one."""

    scope: Scope
    log: str
    expected_version: int
    append: tuple[Any, ...] = ()
    replace: Mapping[int, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "append", freeze(tuple(self.append)))
        object.__setattr__(self, "replace", freeze(dict(self.replace)))


Write = Change | Deletion | LogChange


@dataclass(frozen=True)
class VersionedLog:
    """A log's entries in order, and its version. Version 0: no such log."""

    version: int
    entries: tuple[Any, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "entries", freeze(tuple(self.entries)))


@dataclass(frozen=True)
class UpdateResult:
    applied: bool
    conflicts: tuple[Write, ...] = field(default=())


def write_target(write: Write) -> tuple[Scope, str, str]:
    """What a write changes: records and logs are separate namespaces."""
    if isinstance(write, LogChange):
        return (write.scope, "log", write.log)
    return (write.scope, "record", write.key)


class StateStore(ABC):
    @abstractmethod
    async def read(self, scope: Scope, key: str) -> VersionedValue:
        """A missing key reads as version 0 with no value."""

    @abstractmethod
    async def read_scope(self, scope: Scope) -> Mapping[str, VersionedValue]:
        """Every key stored under `scope`."""

    @abstractmethod
    async def scopes(self, owner: str) -> list[Scope]:
        """Every scope `owner` has stored records or logs under."""

    @abstractmethod
    async def log_version(self, scope: Scope, log: str) -> int:
        """The log's version, without reading its entries; 0 if it is missing."""

    @abstractmethod
    async def read_log(self, scope: Scope, log: str) -> VersionedLog:
        """Every entry of the log, in order."""

    async def apply(self, changes: Sequence[Write]) -> UpdateResult:
        """Apply every write, or none if any expected version is stale.

        Rejects a batch with more than one write to the same record or log:
        each write's expected version is checked against the stored one
        before anything is written, so two such writes would both appear to
        apply, and the later one would silently overwrite the earlier one.
        Rejects a `LogChange` that replaces a position the log doesn't have.
        """
        targets = Counter(write_target(c) for c in changes)
        duplicates = sorted(str(key) for key, count in targets.items() if count > 1)
        if duplicates:
            raise ValueError(f"apply() received more than one change for: {duplicates}")
        return await self._apply(changes)

    @abstractmethod
    async def _apply(self, changes: Sequence[Write]) -> UpdateResult:
        """`changes` names no record or log more than once; see `apply`."""

    async def compare_and_set(
        self, scope: Scope, key: str, expected_version: int, value: Any
    ) -> UpdateResult:
        return await self.apply([Change(scope, key, expected_version, value)])

    async def close(self) -> None:  # noqa: B027 - optional hook; nothing to release by default
        """Release backend resources."""
