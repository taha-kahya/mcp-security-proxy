"""Hash chain over the JSON Lines audit log (plan MR S5).

Every line the sink writes carries two fields besides the record:

- `seq`: 0 for the first chained record, then one more per line;
- `prev_sha256`: the SHA-256 of the previous line's text (UTF-8, without
  its line terminator), or `GENESIS` for the first line of the file.

What this proves, and what it doesn't. The hash is unkeyed and the chain
starts from a fixed genesis, so it is tamper-evident against partial edits
only: an edit, insertion, deletion or reordering breaks the link from the
line after it, and `verify` reports the first break. It does not stop
someone who can write the file:

- an edit to the last record has no later line to break;
- removing records from the end leaves a valid, shorter chain;
- the whole log can be rewritten from genesis with every `seq` and
  `prev_sha256` recomputed.

All three change the last hash `verify` reports, so the guarantee holds
only if that hash is anchored somewhere the proxy can't write (another
host, a ticket, a signed note) and compared later. Line terminators are
not hashed, so converting the file between LF and CRLF is not reported.

Lines written before chaining existed (no `prev_sha256`) are accepted only
as a prefix: the first chained line links to the last of them, and once a
chained line appears, every later line must be chained. A prefix is still
unprotected text, so `verify_audit` fails on one unless the operator says
the log predates chaining (`--allow-unchained-prefix`).

A rotated file starts a new chain at `GENESIS`; anchor the old file's last
hash before rotating it.

A crash mid-write leaves a partial last line, which stops the sink from
extending the file (appending would hide the damage). `repair_partial_tail`
moves that fragment aside, which `verify_audit --repair` runs.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

GENESIS = "0" * 64
SEQ_FIELD = "seq"
PREV_FIELD = "prev_sha256"
_TAIL_CHUNK = 64 * 1024


class AuditChainError(Exception):
    """The audit log can't be extended safely, for example after a partial write."""


def line_hash(line: str) -> str:
    """The hash the next line stores: of this line's text, without its terminator."""
    return hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainHead:
    """Where the next record continues the chain."""

    next_seq: int
    prev_sha256: str

    @classmethod
    def start(cls) -> ChainHead:
        return cls(0, GENESIS)

    def after(self, line: str) -> ChainHead:
        return ChainHead(self.next_seq + 1, line_hash(line))


def chained_line(record: dict[str, Any], head: ChainHead) -> str:
    """The record as one JSON line (no terminator), linked to `head`."""
    if SEQ_FIELD in record or PREV_FIELD in record:
        raise ValueError(f"audit records must not define {SEQ_FIELD!r} or {PREV_FIELD!r}")
    linked = {**record, SEQ_FIELD: head.next_seq, PREV_FIELD: head.prev_sha256}
    return json.dumps(linked, ensure_ascii=False, separators=(",", ":"))


def read_head(path: Path) -> ChainHead:
    """The head after the file's last line, for a sink that appends to it.

    Raises `AuditChainError` if the file doesn't end with a line terminator
    (a write was cut off) or its last line isn't a JSON object, since
    appending after either would hide the damage.
    """
    last = _last_line(path)
    if last is None:
        return ChainHead.start()
    entry = _parse(last)
    if entry is None:
        raise AuditChainError(f"audit log {path} ends with a line that is not a JSON object")
    seq = entry.get(SEQ_FIELD)
    next_seq = seq + 1 if PREV_FIELD in entry and _is_seq(seq) else 0
    return ChainHead(next_seq, line_hash(last))


def _last_line(path: Path) -> str | None:
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return None
        f.seek(size - 1)
        if f.read(1) != b"\n":
            raise AuditChainError(
                f"audit log {path} ends with a partial line, probably from a crash mid-write; "
                f"run `python -m mcp_security_proxy.app.verify_audit --repair {path}`"
            )
        tail = b""
        position = size
        while True:
            step = min(_TAIL_CHUNK, position)
            position -= step
            f.seek(position)
            tail = f.read(step) + tail
            body = tail[:-1]  # without the final terminator
            newline = body.rfind(b"\n")
            if newline != -1:
                return body[newline + 1 :].decode("utf-8")
            if position == 0:
                return body.decode("utf-8")


def _is_seq(value: Any) -> TypeGuard[int]:
    """A JSON integer: `true` and `1.0` compare equal to 1 in Python but aren't one."""
    return type(value) is int


def partial_tail_path(path: Path) -> Path:
    return path.with_name(path.name + ".partial")


def repair_partial_tail(path: Path) -> int:
    """Move an incomplete last line into `<log>.partial` and cut it from the log.

    Only that case is repaired: the fragment is a record whose write never
    returned, so nothing acted on it. Returns the number of bytes moved, 0
    when the log already ends with a line terminator. Refuses to overwrite
    an earlier fragment, which the operator must look at first.
    """
    with path.open("r+b") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return 0
        f.seek(size - 1)
        if f.read(1) == b"\n":
            return 0
        start = _start_of_last_line(f, size)
        f.seek(start)
        fragment = f.read()
        aside = partial_tail_path(path)
        try:
            with aside.open("xb") as out:
                out.write(fragment)
                out.flush()
                os.fsync(out.fileno())
        except FileExistsError:
            raise AuditChainError(
                f"{aside} already exists; inspect and remove it before repairing again"
            ) from None
        f.truncate(start)
        f.flush()
        os.fsync(f.fileno())
    return len(fragment)


def _start_of_last_line(f: Any, size: int) -> int:
    """The offset just after the last line terminator, or 0."""
    position = size
    while position > 0:
        step = min(_TAIL_CHUNK, position)
        position -= step
        f.seek(position)
        newline = f.read(step).rfind(b"\n")
        if newline != -1:
            return position + newline + 1
    return 0


def _parse(line: str) -> dict[str, Any] | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


@dataclass(frozen=True)
class VerifyReport:
    """`break_line` is 1-based; `None` means the whole file verified."""

    records: int
    unchained_prefix: int
    last_sha256: str
    break_line: int | None = None
    reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.break_line is None


def verify(path: Path) -> VerifyReport:
    """Check every link in the file and report the first break, if any."""
    prev = GENESIS
    expected_seq = 0
    chained = 0
    unchained = 0
    with path.open("rb") as f:
        for number, raw in enumerate(f, start=1):
            if not raw.endswith(b"\n"):
                return _broken(chained, unchained, prev, number, "the last line is incomplete")
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                return _broken(chained, unchained, prev, number, "the line is not UTF-8")
            entry = _parse(line)
            if entry is None:
                return _broken(chained, unchained, prev, number, "the line is not a JSON object")
            if PREV_FIELD not in entry:
                if chained:
                    reason = "an unchained line after chaining began"
                    return _broken(chained, unchained, prev, number, reason)
                unchained += 1
                prev = line_hash(line)
                continue
            if entry[PREV_FIELD] != prev:
                reason = "it does not link to the previous line"
                return _broken(chained, unchained, prev, number, reason)
            seq = entry.get(SEQ_FIELD)
            if not _is_seq(seq) or seq != expected_seq:
                return _broken(chained, unchained, prev, number, f"expected seq {expected_seq}")
            chained += 1
            expected_seq += 1
            prev = line_hash(line)
    return VerifyReport(chained, unchained, prev)


def _broken(chained: int, unchained: int, prev: str, line: int, reason: str) -> VerifyReport:
    return VerifyReport(chained, unchained, prev, break_line=line, reason=reason)
