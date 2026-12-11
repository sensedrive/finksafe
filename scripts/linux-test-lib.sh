# Helpers for scripts/linux-smoke.sh and scripts/linux-install-test.sh (sourced inside the test containers, as root).
# Output: one PASS/FAIL line per check, never a secret.
# shellcheck shell=bash

pass=0
failed=0

check() { # description, command…
  local description="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS  $description"
    pass=$((pass + 1))
  else
    echo "FAIL  $description"
    failed=$((failed + 1))
  fi
}

cli() { /usr/local/bin/finksafe-cli "$@"; }
as() { local user="$1"; shift; runuser -u "$user" -- "$@"; }
contains() { grep -q -- "$2" <<<"$1"; }
lacks() { ! grep -q -- "$2" <<<"$1"; }

exit_code() { # expected code, command…
  local expected="$1"
  shift
  local code=0
  "$@" >/dev/null 2>&1 || code=$?
  [ "$code" = "$expected" ]
}

# Request channel (what the MCP server sends). JSON comes on stdin, so the agent key is never a process argument.
agent_at() { # port – JSON request → JSON reply
  python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
s.sendall(sys.stdin.buffer.read() + b"\n")
data = b""
while b"\n" not in data:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.split(b"\n")[0].decode())' "$1"
}
agent() { agent_at 47123; } # JSON request → JSON reply on the default port

field() { # JSON on stdin, dotted path → value
  python3 -c '
import json, sys
value = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    value = value.get(part) if isinstance(value, dict) else None
if isinstance(value, float) and value.is_integer():
    value = int(value)
print("" if value is None else value)' "$1"
}

# Mock API for plugin e2e-bearer on 127.0.0.1:47144: /v2/account checks the token, /v1/echo leaks it back.
# Sets $token (the entry's secret) and $mock (server pid).
start_mock() {
  token="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
  printf '%s' "$token" >/tmp/mock-token
  chmod 0600 /tmp/mock-token
  python3 - <<'PY' &
import http.server, json
token = open("/tmp/mock-token").read()
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + token:
            status, body = 401, {"error": "unauthorized"}
        elif self.path == "/v2/account":
            status, body = 200, {"account": "smoke"}
        elif self.path == "/v1/echo":
            status, body = 200, {"leak": token, "items": [1, 2, 3]}
        else:
            status, body = 404, {"error": "not_found"}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", 47144), Handler).serve_forever()
PY
  # shellcheck disable=SC2034  # read by the caller's cleanup
  mock=$!
}
