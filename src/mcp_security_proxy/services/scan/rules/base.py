"""What a rule is: a pure function from one analyzed string to evidence."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from re import Match, Pattern
from typing import Protocol

from mcp_security_proxy.sdk import Confidence, Detector, MatchKind
from mcp_security_proxy.services.scan.views import Located, TextViews, View


@dataclass(frozen=True)
class Evidence:
    """A rule's hit in one string, before Scan places it in the scanned value."""

    kind: MatchKind
    located: Located
    confidence: Confidence
    label: str = ""


@dataclass(frozen=True)
class PrefilteredPattern:
    """A pattern that is slow to search for, and cheap signs that it may match.

    `hints` start with fixed text, which Python finds far faster than it
    tries an alternation at every position. They only skip work: every match
    of `pattern` must contain a match of some hint, so when none is found the
    pattern can't match either. Hints are searched in the lowered text when
    the pattern ignores case.
    """

    pattern: Pattern[str]
    hints: tuple[Pattern[str], ...]

    def finditer(self, view: View) -> Iterator[Match[str]]:
        text = view.lowered if self.pattern.flags & re.IGNORECASE else view.text
        if any(hint.search(text) for hint in self.hints):
            yield from self.pattern.finditer(view.text)


class Rule(Protocol):
    detector: Detector

    def detect(self, text: TextViews) -> Iterable[Evidence]: ...


def search(
    pattern: Pattern[str], view: View, kind: MatchKind, confidence: Confidence
) -> Iterator[Evidence]:
    """Every match of `pattern` in `view`, located in the original text."""
    for match in pattern.finditer(view.text):
        if match.end() > match.start():
            yield Evidence(kind, view.locate(*match.span()), confidence)
