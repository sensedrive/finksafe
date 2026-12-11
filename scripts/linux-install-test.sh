#!/usr/bin/env bash
# Install test (ADR 0005) in a Docker container with systemd as PID 1 (Ubuntu 24.04, docker/linux/systemd.Dockerfile):
# scripts/install-linux.sh, systemd-analyze verify, the hardened unit with its encrypted vault key (host key – a
# container has no TPM), admin group, agent approval, sync folder drop-ins, uninstall, reinstall, purge.
# Prints only booleans and counts – never a secret. Needs a privileged container (systemd).
#   scripts/linux-install-test.sh [--no-build]
set -euo pipefail

if [ "${1:-}" != "--inside" ]; then
  cd "$(dirname "$0")/.."
  image="${FINKSAFE_SWIFT_IMAGE:-swift:6.1-jammy}"
  [ "${1:-}" = "--no-build" ] || scripts/linux-build.sh --no-test >/dev/null
  arch="$(docker run --rm "$image" uname -m)"
  docker build -q -t finksafe-linux-systemd -f docker/linux/systemd.Dockerfile docker/linux >/dev/null
  name="finksafe-install-test-$$"
  trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
  docker run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    -v "$PWD":/src:ro -v "$PWD/build/linux/$arch":/bins:ro finksafe-linux-systemd >/dev/null
  for _ in $(seq 1 50); do
    state="$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)"
    [ "$state" = running ] || [ "$state" = degraded ] && break
    sleep 0.2
  done
  # Docker makes / a private mount; systemd on a real host keeps it shared, which credentials (ramfs per unit) need.
  docker exec "$name" mount --make-rshared /
  docker exec "$name" bash /src/scripts/linux-install-test.sh --inside
  exit
fi

# ---------------------------------------------------------------- inside the container (root, systemd running)

# shellcheck source=scripts/linux-test-lib.sh
. /src/scripts/linux-test-lib.sh
finish() {
  [ -n "${mock:-}" ] && kill "$mock" 2>/dev/null
  echo "Linux-Installation: $pass bestanden, $failed fehlgeschlagen"
}
trap finish EXIT

socket=/run/finksafe/admin.sock
install_script=/src/scripts/install-linux.sh
admin_cli() { as alice /usr/local/bin/finksafe-cli "$@"; }
ready() {
  for _ in $(seq 1 50); do
    cli status >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  return 1
}

useradd -m alice
useradd -m mallory
install -d -m 0770 -o alice -g alice /srv/sync

check "install-linux.sh (Binaries aus build/linux, Sync-Ordner /srv/sync, alice als Verwalterin)" \
  "$install_script" --bin-dir /bins --yes --admin alice --sync-folder /srv/sync
check "systemd-analyze verify finksafe.service" systemd-analyze verify /etc/systemd/system/finksafe.service
check "Dienst ist aktiv und aktiviert" systemctl is-active --quiet finksafe
check "Broker läuft als finksafe" test "$(stat -c '%U' "/proc/$(systemctl show -p MainPID --value finksafe)")" = finksafe
check "Tresorschlüssel verschlüsselt in /etc/finksafe (0600 root)" test "$(stat -c '%a %U' /etc/finksafe/vault-key.cred)" = "600 root"
check "Admin-Socket 0660, Gruppe finksafe-admin" test "$(stat -c '%a %G' "$socket")" = "660 finksafe-admin"
check "alice verwaltet (Gruppe finksafe-admin)" admin_cli status
check "mallory: kein Zugriff" contains "$(as mallory /usr/local/bin/finksafe-cli status 2>&1 || true)" "Kein Zugriff"

# Mock plugin and site for the approval round trip; outbound HTTP from inside the sandbox.
install -m 0644 /src/Tests/e2e/plugins/e2e-bearer.json /usr/local/share/finksafe/plugins/
systemctl restart finksafe
check "Neustart mit zusätzlichem Plugin" ready
start_mock
check "entry add (Geheimnis über --stdin)" admin_cli entry add e2e-bearer --name "Mock API" --field url=http://127.0.0.1:47144 --stdin <<<"$token"
agent_key="$(admin_cli key create install-agent | awk '$1 ~ /^fsk_/ {print $1}' || true)"
check "key create" test "${agent_key:0:4}" = "fsk_"
request() { printf '{"op":"request","entry":"mock-api","method":"GET","path":"%s","agent":{"client":"install-test","key":"%s"}}' "$1" "$agent_key" | agent; }
check "Agent: request → locked" test "$(request /v1/echo | field status)" = "locked"
asked="$(printf '{"op":"request_access","entries":["mock-api"],"minutes":10,"wait_seconds":0,"agent":{"key":"%s"}}' "$agent_key" | agent || true)"
check "Agent: request_access → pending" test "$(field status <<<"$asked")" = "pending"
check "alice: approve" admin_cli approve "$(field request_id <<<"$asked")"
answered="$(request /v1/echo || true)"
check "Agent: request → ok/200 aus der Sandbox heraus" test "$(field status <<<"$answered")/$(field http_status <<<"$answered")" = "ok/200"
check "… geschwärzt, ohne Geheimnis" test "$(field redacted <<<"$answered")" -ge 1 -a "$(grep -c -F "$token" <<<"$answered" || true)" = 0
check "Freigabeseite lauscht auf 127.0.0.1:47125" python3 -c 'import socket; socket.create_connection(("127.0.0.1", 47125), timeout=5)'

check "sync create im Sync-Ordner (ReadWritePaths)" cli sync create /srv/sync --name install-test
check "… Gerätedatei im Ordner" compgen -G "/srv/sync/devices/*.fsync"

vault=/var/lib/finksafe/vault.fsv
check "Tresordatei FSV1, 0600 finksafe, ohne Klartext" test \
  "$(head -c 4 "$vault")/$(stat -c '%a %U' "$vault")/$(grep -c -a -F -e "$token" -e "Mock API" "$vault" || true)" = "FSV1/600 finksafe/0"
check "Journal enthält weder Geheimnis noch Agentenschlüssel" test \
  "$(journalctl -u finksafe --no-pager | grep -c -F -e "$token" -e "$agent_key" || true)" = 0
systemctl restart finksafe
check "Neustart: Schlüssel wieder aus systemd-creds, Eintrag lesbar" contains "$(ready && cli entry list)" "mock-api"
echo "INFO  $(systemd-analyze security finksafe.service --no-pager 2>/dev/null | tail -n 1 | sed 's/→ //')"

# Uninstall keeps vault and key; a reinstall reads the vault again. Second sync folder under /home: BindPaths.
check "--uninstall" "$install_script" --uninstall
check "… Dienst, Unit und Binaries weg" test ! -e /etc/systemd/system/finksafe.service -a ! -e /usr/local/bin/finksafe-broker
check "… Tresor und Schlüssel bleiben" test -f "$vault" -a -f /etc/finksafe/vault-key.cred
install -d -m 0700 -o alice -g alice /home/alice/Sync
check "Neuinstallation mit Sync-Ordner unter /home" "$install_script" --bin-dir /bins --yes --no-admin --sync-folder /home/alice/Sync
check "… Drop-in mit ProtectHome=tmpfs und BindPaths" grep -q "BindPaths=/home/alice/Sync" /etc/systemd/system/finksafe.service.d/sync-folder.conf
check "… Eintrag nach Neuinstallation lesbar" contains "$(cli entry list)" "mock-api"
check "… sync leave, sync create unter /home" bash -c "/usr/local/bin/finksafe-cli sync leave && /usr/local/bin/finksafe-cli sync create /home/alice/Sync"
check "… Gerätedatei unter /home/alice/Sync" compgen -G "/home/alice/Sync/devices/*.fsync"
check "--uninstall --purge" "$install_script" --uninstall --purge
check "… Tresor, Schlüssel, Benutzer und Gruppe weg" test ! -e /var/lib/finksafe -a ! -e /etc/finksafe -a \
  "$(getent passwd finksafe; getent group finksafe-admin)" = ""

[ "$failed" = 0 ]
