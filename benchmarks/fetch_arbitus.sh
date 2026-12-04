#!/usr/bin/env sh
# Clone Arbitus at a pinned commit and build its release binary (ADR 0028).
# Usage: benchmarks/fetch_arbitus.sh [DIR]   (default: .benchmarks/arbitus)
# Arbitus is AGPL-3.0: it is run as a separate program and never vendored here.
set -eu

COMMIT="d55d1dffdac3090ee170eb6470bdcd0ff9357664"
DIR="${1:-.benchmarks/arbitus}"

if [ ! -d "$DIR/.git" ]; then
  git clone https://github.com/harbefas/arbitus.git "$DIR"
fi
git -C "$DIR" fetch --quiet origin "$COMMIT"
git -C "$DIR" checkout --quiet "$COMMIT"
cargo build --release --locked --bin arbitus --manifest-path "$DIR/Cargo.toml"
echo "built $DIR/target/release/arbitus at $COMMIT"
