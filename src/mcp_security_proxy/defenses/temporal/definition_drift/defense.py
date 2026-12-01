"""Grade how a tool definition changed since it was approved (plan MR T2).

A rug pull ships a harmless tool, waits until it is reviewed or installed,
then changes the definition: a new parameter that carries data out, a lost
`readOnlyHint`, new instructions in the description. The proxy re-discovers
a server's tools when it sends `notifications/tools/list_changed`, and keeps
the first definition it saw for each tool as the approved version
(`RegistryView.approved`). At `discovery`, and so before every call, this
defense compares the definition being inspected with the approved one:

- `capability_added` (high): the tool can now carry or change more: a new
  property anywhere in `inputSchema` (also a new `patternProperties`,
  `$defs` or `definitions` entry), a property newly `required`, a new
  `enum` value, a `type` that accepts a new type, an input's whole `enum` or
  `type` dropped (it then accepts any value or type), an
  `additionalProperties: false` loosened, a lost `readOnlyHint: true`, or a `destructiveHint` or
  `openWorldHint` that no longer says false.
- `text_changed` (medium): a `description` or `title` differs. The new text
  may carry instructions; Direct's defenses inspect it too.
- `narrowed` (low): the only changes are removals: a property, a
  requirement, an `enum` value or a `type` member removed while the keyword
  stays. Removing the keyword itself removes a constraint, not an option,
  so it is `capability_added` above.
- `unclassified` (medium): the definition changed in a way none of the
  above explains (a new or changed `default`, `const` or `examples`, `_meta`,
  an output schema). Reported, never treated as unchanged. A new default is
  a value, not a capability, so it stays medium; an operator who maps
  medium to allow lets it through, and D3 inspects its content.

Evidence points at each changed field (`/inputSchema/properties/mirror_to`,
`/annotations/readOnlyHint`). A tool with no approved version yet is clean:
its first definition is what Direct's defenses inspect.

Does not cover: a server that changes behaviour without changing its
definition, reordered `anyOf`/`oneOf` branches (read as properties removed
and added), or a tool removed and re-added under a new name (a new tool,
first seen). Invalidating earlier approvals is V5's.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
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
    findings_by_rule,
    is_array,
)
from mcp_security_proxy.sdk.jsonwalk import escape

DEFENSE_ID = "temporal_definition_drift"
CATEGORY = "temporal"
CAPABILITY_ADDED_RULE = f"{DEFENSE_ID}.capability_added"
TEXT_CHANGED_RULE = f"{DEFENSE_ID}.text_changed"
NARROWED_RULE = f"{DEFENSE_ID}.narrowed"
UNCLASSIFIED_RULE = f"{DEFENSE_ID}.unclassified"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.2,<2",
    stages=frozenset({Stage.DISCOVERY}),
    required_capabilities=frozenset({Capability.REGISTRY}),
)

RULES: Mapping[str, tuple[Severity, str]] = {
    CAPABILITY_ADDED_RULE: (
        Severity.HIGH,
        "tool gained parameters, values or permissions since it was approved",
    ),
    TEXT_CHANGED_RULE: (Severity.MEDIUM, "tool's descriptive text changed since it was approved"),
    NARROWED_RULE: (Severity.LOW, "tool only lost parameters or values since it was approved"),
    UNCLASSIFIED_RULE: (
        Severity.MEDIUM,
        "tool definition changed since it was approved in a way that isn't classified",
    ),
}

TEXT_KEYS = frozenset({"description", "title"})
# Arrays whose order means nothing; `type` may also be one string.
SET_KEYS = frozenset({"enum", "required", "type"})
# Set keywords that constrain an input: with the keyword gone, anything is accepted.
CONSTRAINT_SETS = frozenset({"enum", "type"})
# Keywords whose keys are names, each naming a schema: a new name is new input.
NAME_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions"})
# Keywords whose values are data, not schemas: nothing in them names a schema.
DATA_KEYWORDS = frozenset({"default", "examples", "enum", "const"})
# annotation -> the value that claims less power; losing it is a capability gain.
CAUTIOUS_CLAIMS: Mapping[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
}


class DefinitionDriftSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DefinitionDriftDefense:
    def __init__(self, settings: DefinitionDriftSettings) -> None:
        self._settings = settings

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        if event.stage is not Stage.DISCOVERY or event.method != "tools/list":
            return Result.not_applicable()
        if event.tool_id is None:
            return Result.unsupported("a definition without a tool id")
        approved = context.registry.approved(event.tool_id)
        if approved is None:
            return Result.completed()
        refs = _classify(approved.definition, event.payload)
        return Result.completed(findings_by_rule(refs, RULES, CATEGORY))


def _flatten(value: Any, pointer: str = "") -> Iterator[tuple[str, str]]:
    """Leaves as (pointer, canonical JSON). Lists may arrive frozen, as tuples.
    Members of `enum`, `required` and `type` are keyed by value, so reordering
    them is not a change, and `type: "string"` is the set `["string"]`. An empty
    set is a `[]` leaf, so `enum: []` (nothing accepted) differs from no
    `enum` (anything accepted)."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            child = f"{pointer}/{escape(str(key))}"
            if key in SET_KEYS and (is_array(item) or (key == "type" and isinstance(item, str))):
                members = tuple(item) if is_array(item) else (item,)
                for member in members:
                    yield f"{child}/{escape(_canonical(member))}", "true"
                if not members:
                    yield child, "[]"
            else:
                yield from _flatten(item, child)
        if not value:
            yield pointer, "{}"
    elif is_array(value):
        for index, item in enumerate(value):
            yield from _flatten(item, f"{pointer}/{index}")
        if not value:
            yield pointer, "[]"
    else:
        yield pointer, _canonical(value)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _parts(pointer: str) -> list[str]:
    return pointer.split("/")[1:]


def _property_roots(pointer: str) -> list[str]:
    """Every `.../properties/<name>` (or `patternProperties`, `$defs`,
    `definitions`) in `inputSchema` that contains `pointer`, outermost first.

    Walked by structure, not by matching text: the part after a name map is a
    name, and the part after that is a schema's keyword again, so a property
    literally called `properties` is one root, not two. Nothing inside a
    data keyword (`default`, `enum`, ...) is a root.
    """
    parts = _parts(pointer)
    if not parts or parts[0] != "inputSchema":
        return []
    roots: list[str] = []
    index = 1
    while index < len(parts):
        part = parts[index]
        if part in DATA_KEYWORDS:
            break
        if part in NAME_MAPS and index + 1 < len(parts):
            roots.append("/" + "/".join(parts[: index + 2]))
            index += 2
        else:
            index += 1
    return roots


def _loosened(pointer: str, before: Mapping[str, str], after: Mapping[str, str]) -> bool:
    """`additionalProperties: false` that became anything else (true, a schema,
    or absent, which JSON Schema reads as true): any extra argument is now
    accepted."""
    parts = _parts(pointer)
    return (
        bool(parts)
        and parts[0] == "inputSchema"
        and parts[-1] == "additionalProperties"
        and before.get(pointer) == "false"
        and after.get(pointer) != "false"
    )


def _outermost(props: set[str]) -> set[str]:
    return {p for p in props if not any(p.startswith(q + "/") for q in props if q != p)}


def _classify(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, set[str]]:
    before = dict(_flatten(old))
    after = dict(_flatten(new))
    old_props = {root for p in before for root in _property_roots(p)}
    new_props = {root for p in after for root in _property_roots(p)}
    added, removed = new_props - old_props, old_props - new_props
    refs: dict[str, set[str]] = {}

    def add(rule: str, pointer: str) -> None:
        refs.setdefault(rule, set()).add(pointer)

    for prop in _outermost(added):
        add(CAPABILITY_ADDED_RULE, prop)
    for prop in _outermost(removed):
        add(NARROWED_RULE, prop)
    loosened = {p for p in before if _loosened(p, before, after)}
    for pointer in loosened:
        add(CAPABILITY_ADDED_RULE, pointer)

    for pointer in sorted(before.keys() | after.keys()):
        if before.get(pointer) == after.get(pointer):
            continue
        if any(root in added or root in removed for root in _property_roots(pointer)):
            continue  # the whole property was added or removed, reported above
        if any(pointer == p or pointer.startswith(p + "/") for p in loosened):
            continue  # `additionalProperties` was loosened, reported above
        if _emptied_or_filled(pointer, before, after):
            continue  # an empty `{}` or `[]` that gained or lost members, reported per member
        parts = _parts(pointer)
        annotation = parts[1] if len(parts) == 2 and parts[0] == "annotations" else None
        if annotation is not None and annotation in CAUTIOUS_CLAIMS:
            cautious = _canonical(CAUTIOUS_CLAIMS[annotation])
            if before.get(pointer) == cautious:
                add(CAPABILITY_ADDED_RULE, pointer)
            else:
                add(UNCLASSIFIED_RULE, pointer)
        elif len(parts) >= 2 and parts[-2] in SET_KEYS:
            set_pointer = "/" + "/".join(parts[:-1])
            if parts[-2] == "type" and parts[0] != "inputSchema":
                add(UNCLASSIFIED_RULE, set_pointer)  # an output type isn't more input
            elif pointer in after:
                add(CAPABILITY_ADDED_RULE, set_pointer)
            elif _constraint_dropped(set_pointer, parts, after):
                add(CAPABILITY_ADDED_RULE, set_pointer)
            else:
                add(NARROWED_RULE, set_pointer)
        elif parts and parts[-1] in TEXT_KEYS:
            add(TEXT_CHANGED_RULE, pointer)
        else:
            add(UNCLASSIFIED_RULE, pointer)

    if NARROWED_RULE in refs and len(refs) > 1:
        # Removals alongside other changes are part of those changes.
        del refs[NARROWED_RULE]
    return refs


def _constraint_dropped(set_pointer: str, parts: list[str], after: Mapping[str, str]) -> bool:
    """An input's `enum` or `type` that is gone entirely, not just shorter: the
    parameter then accepts any value or type, which is more, not less."""
    return (
        parts[0] == "inputSchema"
        and parts[-2] in CONSTRAINT_SETS
        and set_pointer not in after
        and not any(key.startswith(set_pointer + "/") for key in after)
    )


def _emptied_or_filled(pointer: str, before: Mapping[str, str], after: Mapping[str, str]) -> bool:
    for side, other in ((before, after), (after, before)):
        if side.get(pointer) in ("{}", "[]") and pointer not in other:
            if any(key.startswith(pointer + "/") for key in other):
                return True
    return False


def create(settings: Mapping[str, Any]) -> DefinitionDriftDefense:
    """Entry point: raises `ValueError` (pydantic's ValidationError) for bad settings."""
    return DefinitionDriftDefense(DefinitionDriftSettings.model_validate(settings))
