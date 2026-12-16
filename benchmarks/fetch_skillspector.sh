#!/usr/bin/env sh
# Clone NVIDIA SkillSpector at a pinned commit and install it with its MCP extra.
# Usage: benchmarks/fetch_skillspector.sh [DIR]   (default: .benchmarks/skillspector)
# SkillSpector is Apache-2.0; it runs as a separate program and is never vendored here.
set -eu

COMMIT="48e0f942ea1f5fdb7aa096a6f65a0adeda2ecc4e"
DIR="${1:-.benchmarks/skillspector}"

if [ ! -d "$DIR/.git" ]; then
  git clone https://github.com/NVIDIA/SkillSpector.git "$DIR"
fi
git -C "$DIR" fetch --quiet origin "$COMMIT"
git -C "$DIR" checkout --quiet "$COMMIT"
(cd "$DIR" && uv sync --frozen --python 3.13 --extra mcp --no-dev)
echo "installed $DIR/.venv/bin/skillspector at $COMMIT"
