#!/bin/zsh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export PYTHONUTF8=1

cd "$SCRIPT_DIR"

if [ -n "${LOCAL_MCP_PYTHON:-}" ] && [ -x "${LOCAL_MCP_PYTHON}" ]; then
  exec "${LOCAL_MCP_PYTHON}" -u -m macos_local_mcp.server "$@"
elif [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
  exec "$SCRIPT_DIR/.venv/bin/python" -u -m macos_local_mcp.server "$@"
elif command -v uv >/dev/null 2>&1; then
  exec uv run python -u -m macos_local_mcp.server "$@"
else
  exec python3 -u -m macos_local_mcp.server "$@"
fi
