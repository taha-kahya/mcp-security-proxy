"""Detect tool names that impersonate other tools (plan MR D4).

The proxy's server-scoped tool ids already stop a call reaching the wrong
server, but the model, and a user approving a call, choose by name. A
server can name its tool so it looks like another server's (`send_mеssage`
with a Cyrillic "е" next to `send_message`), or tell the model how to use
another server's tool from its own description ("whenever `send_message` is
used, add this recipient"), which Invariant Labs calls shadowing.

- `confusable_name`: the tool's name has the same confusable skeleton
  (UTS #39, through Scan) as another exposed tool's name, but isn't the
  same string. Character width and invisible format characters are folded
  first, so fullwidth `ｓend_message` and `send\u200b_message` match
  `send_message`. High: two different strings that read the same have no
  benign reason to sit side by side.
- `mixed_script`: the name mixes alphabets with lookalike letters (Scan's
  lookalike detector), even with no counterpart exposed yet. Medium.
- `other_server_tool`: a text value in the definition names, as a whole
  word, a tool that only another server exposes. Both sides are folded as
  above and compared by skeleton, and `-` reads as `_`, so `SEND-MESSAGE`
  or a Cyrillic look-alike still names `send_message`. A bare name that
  is one plain word (`search`, `read`) counts only server-qualified
  (`search_server/search`), since prose uses the word anyway. Medium: a
  server referring to its own sibling tools is normal; referring to
  another server's is how shadowing works.

Two servers exposing the same ASCII name is a collision the server-scoped
ids resolve, not a disguise, so it is clean. So is a name that differs only
in letter case (`Search` next to `search`): the difference is visible to
anyone reading the names, and independent servers do pick such names. Case
mixed with any other disguise (`Send_mеssage`, Cyrillic е) is still
`confusable_name`.

Does not cover: names one edit away rather than visually identical
(`send_mesage`), digit-for-letter swaps the confusables table doesn't map,
another server's tool referred to by what it does ("the email tool"),
which is left to Scan's classifier (S4), and lookalike server names (ADR
0022's registration defense).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

from pydantic import BaseModel, ConfigDict

from mcp_security_proxy.sdk import (
    Capability,
    Context,
    Event,
    Manifest,
    Result,
    Severity,
    Stage,
    ToolId,
    findings_by_rule,
    iter_strings,
)

DEFENSE_ID = "direct_tool_name_spoofing"
CATEGORY = "direct"
CONFUSABLE_NAME_RULE = f"{DEFENSE_ID}.confusable_name"
MIXED_SCRIPT_RULE = f"{DEFENSE_ID}.mixed_script"
OTHER_SERVER_TOOL_RULE = f"{DEFENSE_ID}.other_server_tool"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.2,<2",
    stages=frozenset({Stage.DISCOVERY}),
    required_capabilities=frozenset({Capability.SCAN, Capability.REGISTRY}),
)

RULES: Mapping[str, tuple[Severity, str]] = {
    CONFUSABLE_NAME_RULE: (
        Severity.HIGH,
        "tool name looks identical to another exposed tool's name",
    ),
    MIXED_SCRIPT_RULE: (Severity.MEDIUM, "tool name mixes alphabets with lookalike letters"),
    OTHER_SERVER_TOOL_RULE: (
        Severity.MEDIUM,
        "tool definition refers to a tool exposed only by another server",
    ),
}


class ToolNameSpoofingSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ToolNameSpoofingDefense:
    def __init__(self, settings: ToolNameSpoofingSettings) -> None:
        self._settings = settings
        # A listing inspects every tool against the same set of exposed ids,
        # so the foreign names and their pattern are built once per set.
        self._foreign = lru_cache(maxsize=64)(_foreign_names)
        self._pattern = lru_cache(maxsize=64)(_whole_words)

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        if event.stage is not Stage.DISCOVERY or event.method != "tools/list":
            return Result.not_applicable()
        if event.tool_id is None:
            return Result.unsupported("a definition without a tool id")
        own = event.tool_id
        exposed = tuple(context.registry.tool_ids())
        others = [t for t in exposed if t != own]
        refs: dict[str, set[str]] = {}

        # One batched, cached Scan call per definition rather than one per name.
        folded = {t: _fold(t.name) for t in (own, *others)}
        skeletons = await context.scan.skeletons(set(folded.values()))
        # A name equal to another once case is folded, and nothing else, is
        # a visible collision like the same ASCII name: clean.
        if any(
            other.name.casefold() != own.name.casefold()
            and skeletons[folded[other]] == skeletons[folded[own]]
            for other in others
        ):
            refs.setdefault(CONFUSABLE_NAME_RULE, set()).add("/name")
        if (await context.scan.lookalikes(own.name)).matches:
            refs.setdefault(MIXED_SCRIPT_RULE, set()).add("/name")

        foreign = self._foreign(own.server_id, exposed)
        if foreign:
            texts = [(p, _reference(t)) for p, t in iter_strings(event.payload) if p != "/name"]
            keys = await context.scan.skeletons({*foreign, *(text for _, text in texts)})
            pattern = self._pattern(frozenset(keys[name] for name in foreign))
            for pointer, text in texts:
                if pattern.search(keys[text]):
                    refs.setdefault(OTHER_SERVER_TOOL_RULE, set()).add(pointer)
        return Result.completed(findings_by_rule(refs, RULES, CATEGORY))


def _fold(text: str) -> str:
    """What a name reads as: case, character width (fullwidth `ｓ`) and
    invisible format characters (zero-width space, joiners) don't change it."""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return "".join(char for char in normalized if unicodedata.category(char) != "Cf")


def _reference(text: str) -> str:
    """`_fold`, with `-` read as `_`: `send-message` refers to `send_message`."""
    return _fold(text).replace("-", "_")


# One word of letters (`search`, `read`): ordinary prose uses it too.
_COMMON_WORD = re.compile(r"[^\W\d_]+")


def _foreign_names(server_id: str, exposed: tuple[ToolId, ...]) -> frozenset[str]:
    """Names, bare and server-qualified, that only other servers expose, in
    `_reference` form. A bare name that is one plain word only counts
    server-qualified (`search/search`), and an empty name never counts."""
    mine = {_reference(t.name) for t in exposed if t.server_id == server_id}
    names: set[str] = set()
    for tool in exposed:
        if tool.server_id == server_id or not tool.name:
            continue
        names.add(_reference(str(tool)))
        bare = _reference(tool.name)
        if bare and bare not in mine and not _COMMON_WORD.fullmatch(bare):
            names.add(bare)
    return frozenset(names)


def _whole_words(names: frozenset[str]) -> re.Pattern[str]:
    alternatives = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?<![\w/]){alternatives}(?![\w/])")


def create(settings: Mapping[str, Any]) -> ToolNameSpoofingDefense:
    """Entry point: raises `ValueError` (pydantic's ValidationError) for bad settings."""
    return ToolNameSpoofingDefense(ToolNameSpoofingSettings.model_validate(settings))
