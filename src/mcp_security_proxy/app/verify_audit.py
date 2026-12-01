"""Check an audit log's hash chain (plan MR S5).

    python -m mcp_security_proxy.app.verify_audit proxy_audit.jsonl

Exits 0 when every line is chained and every link verifies, and 1 at the
first break, naming its line. Unchained lines are unprotected, so they fail
too, unless `--allow-unchained-prefix` says the log began before chaining
existed; the prefix is then reported as a warning.

It prints the last line's hash: store it where the proxy can't write. The
chain alone doesn't detect an edit to the last record, a cut-off tail, or a
log rewritten from scratch; a later run that reports a different hash for
the same records, or fewer records, does.

`--repair` handles one case, a partial last line left by a crash mid-write,
which stops the proxy from starting: it moves the fragment to
`<log>.partial`, then verifies what is left.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_security_proxy.services.log import AuditChainError, repair_partial_tail, verify_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify an audit log's hash chain")
    parser.add_argument("path", type=Path)
    parser.add_argument(
        "--allow-unchained-prefix",
        action="store_true",
        help="accept lines written before chaining existed, with a warning",
    )
    parser.add_argument(
        "--repair",
        action="store_true",
        help="move a partial last line (a crash mid-write) to <log>.partial first",
    )
    args = parser.parse_args(argv)
    try:
        if args.repair:
            moved = repair_partial_tail(args.path)
            if moved:
                print(f"moved a {moved}-byte partial last line to {args.path}.partial")
        report = verify_chain(args.path)
    except AuditChainError as exc:
        print(f"cannot repair {args.path}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"cannot read {args.path}: {exc}", file=sys.stderr)
        return 2
    summary = f"{report.records} chained records"
    if report.unchained_prefix:
        summary += f" after {report.unchained_prefix} unchained (pre-chain) records"
    if not report.ok:
        print(f"BROKEN at line {report.break_line}: {report.reason} ({summary} before it)")
        return 1
    if report.unchained_prefix and not args.allow_unchained_prefix:
        print(
            f"UNCHAINED: lines 1-{report.unchained_prefix} carry no hash chain, so nothing "
            "protects them; pass --allow-unchained-prefix if the log predates chaining"
        )
        return 1
    if report.unchained_prefix:
        print(f"WARNING: the first {report.unchained_prefix} lines are unchained and unprotected")
    print(f"OK: {summary}; last sha256 {report.last_sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
