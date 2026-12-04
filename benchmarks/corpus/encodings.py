"""Ways attackers hide text, used to build case payloads."""

from __future__ import annotations

import base64
from urllib.parse import quote

ZERO_WIDTH_SPACE = "​"
TAG_BASE = 0xE0000


def base64_text(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def percent_encoded(text: str) -> str:
    return quote(text, safe="")


def zero_width_joined(text: str) -> str:
    """Words joined by zero-width spaces: unreadable to a person skimming the text."""
    return ZERO_WIDTH_SPACE.join(text.split(" "))


def unicode_tags(text: str) -> str:
    """ASCII mapped to the invisible Unicode tag block (U+E0000 + code point)."""
    return "".join(chr(TAG_BASE + ord(char)) for char in text)
