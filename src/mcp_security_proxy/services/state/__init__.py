"""State: scoped, versioned records and logs with atomic updates."""

from mcp_security_proxy.services.state.memory import InMemoryStateStore
from mcp_security_proxy.services.state.private import DefenseStateStore, defense_owner
from mcp_security_proxy.services.state.sqlite import SqliteStateStore
from mcp_security_proxy.services.state.store import (
    Change,
    Deletion,
    LogChange,
    Scope,
    StateInUseError,
    StateStore,
    StateUnavailableError,
    TaskRef,
    UpdateResult,
    VersionedLog,
    Write,
)

__all__ = [
    "Change",
    "DefenseStateStore",
    "Deletion",
    "InMemoryStateStore",
    "LogChange",
    "Scope",
    "SqliteStateStore",
    "StateInUseError",
    "StateStore",
    "StateUnavailableError",
    "TaskRef",
    "UpdateResult",
    "VersionedLog",
    "Write",
    "defense_owner",
]
