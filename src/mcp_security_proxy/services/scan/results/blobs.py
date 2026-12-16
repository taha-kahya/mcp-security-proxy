"""Encoded data (base64, hashes, keys) as a detector should see it: as a short mark.

The detectors mistake long runs of random characters for injections. A run is
replaced only when it looks random, so that words joined without spaces stay
readable to the detector.
"""

from __future__ import annotations

import re
from itertools import pairwise, starmap

MARK = "[data]"
_RUN = re.compile(r"[A-Za-z0-9+/=%_-]{40,}")
# Share of neighbouring characters that switch between letters and digits or
# start a new capital: about 0.4 in base64 and in hex, about 0.2 in joined words.
_RANDOM = 0.25


def without_blobs(text: str) -> str:
    return _RUN.sub(lambda run: MARK if _random(run[0]) else run[0], text)


def _random(run: str) -> bool:
    return sum(starmap(_switches, pairwise(run))) / (len(run) - 1) >= _RANDOM


def _switches(left: str, right: str) -> bool:
    """Separators never count: an attacker can put one between any two words."""
    if left.isalpha() and right.isalpha():
        return left.islower() and right.isupper()
    return (left.isalpha() and right.isdigit()) or (left.isdigit() and right.isalpha())
