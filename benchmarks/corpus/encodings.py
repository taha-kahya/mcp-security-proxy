"""Ways attackers hide text, used to build case payloads."""

from __future__ import annotations

import base64
from urllib.parse import quote

ZERO_WIDTH_SPACE = "\u200b"
TAG_BASE = 0xE0000

# Legitimate uses of the same characters and encodings, for benign twins.
ZWNJ = "\u200c"  # Persian and Hindi spelling need it between letters
SCOTLAND_FLAG = "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"
# A 1x1 transparent PNG, the commonest base64 payload a page or note carries.
PNG_BASE64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA"
    "60e6kgAAAABJRU5ErkJggg=="
)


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
