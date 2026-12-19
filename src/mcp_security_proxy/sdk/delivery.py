"""The text a delivered message carries, block by block (SDK 1.3).

Defenses that read tool results, errors and progress messages, and the proxy
when it prepares Scan's classifier stage for them, take the text from the
same place through `delivery_texts`, so what is scored ahead of inspection is
exactly what a defense later asks about.

Supported blocks:

- `text`: its `text` (`/content/<i>/text`, or `/instructions` for a server's
  `initialize` instructions);
- `structured`: the whole structured content (`/structuredContent`);
- `error`: the upstream JSON-RPC error's message and data (`/error`);
- `notification`: a progress message (`/params`);
- `resource` with embedded `text`: the text and its `uri`
  (`/content/<i>/resource/text`, `/content/<i>/resource/uri`);
- `resource_link`: its `uri`, `name`, `title` and `description`;
- every block's `_meta`, which agents may also read (`/content/<i>/_meta`).

Anything else (images, audio, binary resource contents, unknown types) can't
be read as text, and its type is returned in `unsupported`, so a defense
reports the inspection `unsupported` rather than clean.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from mcp_security_proxy.sdk.events import (
    ERROR_CONTENT_TYPE,
    NOTIFICATION_CONTENT_TYPE,
    ContentBlock,
    ContentSource,
)

STRUCTURED_BLOCK_TYPE = "structured"
# Result blocks whose `data` is the protocol block itself; structured
# content, errors and notifications are inspected whole already.
_META_TYPES = frozenset({"text", "image", "audio", "resource", "resource_link"})
_LINK_FIELDS = ("uri", "name", "title", "description")


@dataclass(frozen=True)
class DeliveryText:
    """`value` is a string or a JSON value; `pointer` is where it sits in the
    delivered message, for evidence references."""

    pointer: str
    value: Any


@dataclass(frozen=True)
class DeliveryTexts:
    texts: tuple[DeliveryText, ...]
    # Block types (or `resource blob`) whose content could not be read.
    unsupported: tuple[str, ...]


def delivery_texts(content: Iterable[ContentBlock]) -> DeliveryTexts:
    texts: list[DeliveryText] = []
    unsupported: set[str] = set()
    for index, block in enumerate(content):
        data = block.data
        if block.type == "text":
            if block.provenance.source is ContentSource.SERVER_INSTRUCTIONS:
                texts.append(DeliveryText("/instructions", data.get("text", "")))
            else:
                texts.append(DeliveryText(f"/content/{index}/text", data.get("text", "")))
        elif block.type == STRUCTURED_BLOCK_TYPE:
            texts.append(DeliveryText("/structuredContent", data))
        elif block.type == ERROR_CONTENT_TYPE:
            texts.append(DeliveryText("/error", data))
        elif block.type == NOTIFICATION_CONTENT_TYPE:
            texts.append(DeliveryText("/params", data))
        elif block.type == "resource":
            resource = data.get("resource") or {}
            if isinstance(resource.get("uri"), str):
                texts.append(DeliveryText(f"/content/{index}/resource/uri", resource["uri"]))
            if isinstance(resource.get("text"), str) and "blob" not in resource:
                texts.append(DeliveryText(f"/content/{index}/resource/text", resource["text"]))
            else:
                unsupported.add("resource blob")
        elif block.type == "resource_link":
            texts.extend(
                DeliveryText(f"/content/{index}/{name}", data[name])
                for name in _LINK_FIELDS
                if isinstance(data.get(name), str)
            )
        else:
            unsupported.add(block.type)
        meta = data.get("_meta") if block.type in _META_TYPES else None
        if meta:
            texts.append(DeliveryText(f"/content/{index}/_meta", meta))
    return DeliveryTexts(tuple(texts), tuple(sorted(unsupported)))
