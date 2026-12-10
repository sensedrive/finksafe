#!/bin/sh
# Registers the finksafe MCP server in Claude Code. Configuration comes only from
# environment variables (FINKSAFE_*); a .env file next to the repo root (or
# FINKSAFE_ENV_FILE) fills in whatever is not already set. Stored passwords and tokens
# never appear here; they live only in the Finksafe vault.
#
#   FINKSAFE_BROKER        host:port of the broker (default 127.0.0.1:47123)
#   FINKSAFE_AGENT_KEY     optional agent key (fsk_…) from the Finksafe app; enables MCP `unlock`
#   FINKSAFE_AGENT_NAME    optional name of this agent in the Finksafe audit log
#   FINKSAFE_TIMEOUT_MS    optional, broker answer timeout
#   FINKSAFE_MCP_NAME      server name in Claude (default finksafe)
#   FINKSAFE_CLAUDE_SCOPE  local | user | project (default user)
#   FINKSAFE_MCP_PATH      path to finksafe-mcp.mjs (default: this repo)
#   FINKSAFE_NODE          node binary (default: node on PATH)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ENV_FILE=${FINKSAFE_ENV_FILE:-$ROOT/.env}

if [ -f "$ENV_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    key=${line%%=*}
    value=${line#*=}
    if ! expr "$key" : 'FINKSAFE_[A-Z0-9_]*$' >/dev/null; then
      echo "register-claude: ignoring '$key' in $ENV_FILE (only FINKSAFE_* keys)" >&2
      continue
    fi
    case "$key" in *PASSWORD* | *SECRET* | *TOKEN*)
      echo "register-claude: refusing '$key' – Passwörter gehören nur in den Schlüsselbund" >&2
      exit 1 ;;
    esac
    value=${value#\"}; value=${value%\"}; value=${value#\'}; value=${value%\'}
    eval "current=\${$key-}"
    [ -n "$current" ] || export "$key=$value"
  done < "$ENV_FILE"
fi

NAME=${FINKSAFE_MCP_NAME:-finksafe}
SCOPE=${FINKSAFE_CLAUDE_SCOPE:-user}
export FINKSAFE_BROKER="${FINKSAFE_BROKER:-127.0.0.1:47123}"
export FINKSAFE_MCP_PATH="${FINKSAFE_MCP_PATH:-$ROOT/mcp/finksafe-mcp.mjs}"
export FINKSAFE_NODE="${FINKSAFE_NODE:-$(command -v node)}"

[ -f "$FINKSAFE_MCP_PATH" ] || { echo "register-claude: $FINKSAFE_MCP_PATH not found" >&2; exit 1; }
[ -x "$FINKSAFE_NODE" ] || { echo "register-claude: node not found (set FINKSAFE_NODE)" >&2; exit 1; }
command -v claude >/dev/null || { echo "register-claude: claude CLI not found" >&2; exit 1; }

CONFIG=$("$FINKSAFE_NODE" -e '
  const env = { FINKSAFE_BROKER: process.env.FINKSAFE_BROKER };
  if (process.env.FINKSAFE_TIMEOUT_MS) env.FINKSAFE_TIMEOUT_MS = process.env.FINKSAFE_TIMEOUT_MS;
  if (process.env.FINKSAFE_AGENT_KEY) env.FINKSAFE_AGENT_KEY = process.env.FINKSAFE_AGENT_KEY;
  if (process.env.FINKSAFE_AGENT_NAME) env.FINKSAFE_AGENT_NAME = process.env.FINKSAFE_AGENT_NAME;
  console.log(JSON.stringify({ type: "stdio", command: process.env.FINKSAFE_NODE, args: [process.env.FINKSAFE_MCP_PATH], env }));
')

claude mcp remove "$NAME" --scope "$SCOPE" >/dev/null 2>&1 || true
claude mcp add-json "$NAME" "$CONFIG" --scope "$SCOPE"
echo "registered '$NAME' (scope $SCOPE): $FINKSAFE_NODE $FINKSAFE_MCP_PATH, FINKSAFE_BROKER=$FINKSAFE_BROKER${FINKSAFE_AGENT_KEY:+, agent key set}"
