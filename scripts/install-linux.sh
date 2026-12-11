#!/usr/bin/env bash
# shellcheck disable=SC1111  # German quotes „…“ in user texts
# Installs Finksafe on Linux as a systemd service (docs/adr/0005): broker and finksafe-cli in /usr/local/bin, plugins
# and the MCP server in /usr/local/share/finksafe, system user finksafe, admin group finksafe-admin, vault key
# encrypted with systemd-creds (TPM2 when present, else the host key). Needs root and systemd ≥ 250.
#   sudo scripts/install-linux.sh [--bin-dir DIR] [--sync-folder PATH | --no-sync-folder] [--admin USER | --no-admin] [--yes]
#   sudo scripts/install-linux.sh --uninstall [--purge]
# Without --bin-dir it builds with the local Swift toolchain, else takes build/linux/<arch>/ (make linux).
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
bin=/usr/local/bin
share=/usr/local/share/finksafe
unit=/etc/systemd/system/finksafe.service
dropin=/etc/systemd/system/finksafe.service.d
credential=/etc/finksafe/vault-key.cred
socket=/run/finksafe/admin.sock

mode=install
purge=0
assume_yes=0
bin_dir=
sync_folder=
sync_given=0
admin_user="${SUDO_USER:-}"
admin_given=0

die() { echo "install-linux: $*" >&2; exit 1; }
usage() { sed -n '3,8p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) [ $# -ge 2 ] || usage 64; bin_dir="$2"; shift ;;
    --sync-folder) [ $# -ge 2 ] || usage 64; sync_folder="$2"; sync_given=1; shift ;;
    --no-sync-folder) sync_folder=; sync_given=1 ;;
    --admin) [ $# -ge 2 ] || usage 64; admin_user="$2"; admin_given=1; shift ;;
    --no-admin) admin_user=; admin_given=1 ;;
    --yes|-y) assume_yes=1 ;;
    --uninstall) mode=uninstall ;;
    --purge) purge=1 ;;
    -h|--help) usage ;;
    *) echo "unbekannte Option: $1" >&2; usage 64 ;;
  esac
  shift
done

ask() { # question → 0 for yes (default yes; --yes or no terminal answers yes)
  [ "$assume_yes" = 1 ] || [ ! -t 0 ] && return 0
  local answer
  read -r -p "$1 [J/n] " answer
  [[ ! "$answer" =~ ^[nN] ]]
}

[ "$(id -u)" = 0 ] || die "bitte als root ausführen: sudo $0 $*"
[ -d /run/systemd/system ] || die "systemd läuft hier nicht – Finksafe braucht einen systemd-Dienst"

if [ "$mode" = uninstall ]; then
  systemctl disable --now finksafe.service 2>/dev/null || true
  rm -f "$unit"
  rm -rf "$dropin"
  systemctl daemon-reload
  rm -f "$bin/finksafe-broker" "$bin/finksafe-cli"
  rm -rf "$share"
  if [ "$purge" = 1 ]; then
    rm -rf /var/lib/finksafe /etc/finksafe
    id -u finksafe >/dev/null 2>&1 && userdel finksafe
    getent group finksafe-admin >/dev/null && groupdel finksafe-admin
    getent group finksafe >/dev/null && groupdel finksafe 2>/dev/null || true
    echo "✓ Finksafe entfernt – mit Tresor, Tresorschlüssel, Benutzer finksafe und Gruppe finksafe-admin"
  else
    echo "✓ Finksafe entfernt. Tresor (/var/lib/finksafe) und Tresorschlüssel (/etc/finksafe) bleiben – --purge löscht sie."
  fi
  exit 0
fi

version="$(systemctl --version | awk 'NR == 1 {print $2}')"
if ! { [ "${version%%.*}" -ge 250 ] 2>/dev/null && command -v systemd-creds >/dev/null; }; then
  die "systemd $version ist zu alt: der Tresorschlüssel braucht systemd-creds und LoadCredentialEncrypted= (ab systemd 250, z. B. Debian 12, Ubuntu 24.04, Fedora 36)"
fi

# --- binaries
if [ -z "$bin_dir" ]; then
  if command -v swift >/dev/null; then
    echo "Baue Finksafe mit $(swift --version 2>/dev/null | head -n 1) …"
    build=(swift build -c release --static-swift-stdlib --package-path "$repo")
    # The build directory stays with the user who checked out the repository.
    [ -n "${SUDO_USER:-}" ] && build=(sudo -u "$SUDO_USER" "${build[@]}")
    "${build[@]}" --product finksafe-broker >/dev/null
    "${build[@]}" --product finksafe-cli >/dev/null
    bin_dir="$("${build[@]}" --show-bin-path)"
  elif [ -x "$repo/build/linux/$(uname -m)/finksafe-broker" ]; then
    bin_dir="$repo/build/linux/$(uname -m)"
  else
    die "keine Binaries: Swift installieren (swift.org) oder anderswo „make linux“ und dann --bin-dir build/linux/$(uname -m)"
  fi
fi
for name in finksafe-broker finksafe-cli; do
  [ -x "$bin_dir/$name" ] || die "$bin_dir/$name fehlt"
  if ldd "$bin_dir/$name" 2>/dev/null | grep -q "not found"; then
    die "$name braucht Bibliotheken, die fehlen: $(ldd "$bin_dir/$name" | awk '/not found/ {print $1}' | tr '\n' ' ')(meist libcurl: apt install libcurl4 bzw. dnf install libcurl)"
  fi
done

# --- files
install -d -m 0755 "$bin" "$share/plugins" "$share/toolbox" "$share/mcp"
install -m 0755 "$bin_dir/finksafe-broker" "$bin_dir/finksafe-cli" "$bin/"
rm -f "$share"/plugins/*.json
install -m 0644 "$repo"/plugins/*.json "$share/plugins/"
rm -f "$share"/toolbox/*.json
install -m 0644 "$repo"/toolbox/*.json "$share/toolbox/"
install -m 0644 "$repo/mcp/finksafe-mcp.mjs" "$share/mcp/"
echo "✓ $bin/finksafe-broker, $bin/finksafe-cli, Plugins, Werkzeugkasten und MCP-Server in $share"

# --- users
getent group finksafe-admin >/dev/null || groupadd --system finksafe-admin
if ! id -u finksafe >/dev/null 2>&1; then
  nologin="$(command -v nologin || echo /usr/sbin/nologin)"
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" --comment "Finksafe-Broker" finksafe
fi
echo "✓ Systembenutzer finksafe, Gruppe finksafe-admin"
if [ -n "$admin_user" ] && [ "$admin_user" != root ]; then
  if id -nG "$admin_user" | tr ' ' '\n' | grep -qx finksafe-admin; then
    echo "✓ $admin_user ist schon in finksafe-admin"
  elif [ "$admin_given" = 1 ] || ask "„$admin_user“ in die Gruppe finksafe-admin aufnehmen (darf Finksafe mit finksafe-cli verwalten)?"; then
    usermod -aG finksafe-admin "$admin_user"
    echo "✓ $admin_user in finksafe-admin – gilt nach dem nächsten Anmelden (oder: newgrp finksafe-admin)"
  fi
fi

# --- vault key: 32 random bytes straight into systemd-creds, never on disk or screen in plain text
install -d -m 0700 /etc/finksafe
if [ -f "$credential" ]; then
  echo "✓ Tresorschlüssel vorhanden ($credential) – bleibt"
else
  if systemd-creds has-tpm2 >/dev/null 2>&1; then
    bound="TPM2 und Rechnerschlüssel"
  else
    bound="Rechnerschlüssel (/var/lib/systemd/credential.secret, kein TPM2 gefunden)"
  fi
  (umask 077 && head -c 32 /dev/urandom | systemd-creds encrypt --with-key=auto --name=vault-key - "$credential")
  echo "✓ Tresorschlüssel erzeugt, gebunden an: $bound"
  echo "  Ohne diesen Rechner (bzw. sein TPM) ist der Tresor nicht lesbar – Sicherung über die Tresor-Synchronisation."
fi

# --- unit and optional sync folder
install -m 0644 "$repo/packaging/linux/finksafe.service" "$unit"
if [ "$sync_given" = 0 ] && [ "$assume_yes" = 0 ] && [ -t 0 ]; then
  read -r -p "Sync-Ordner für die Tresor-Synchronisation (z. B. ein Syncthing-Ordner; leer = keiner): " sync_folder
fi
rm -rf "$dropin"
if [ -n "$sync_folder" ]; then
  [[ "$sync_folder" = /* ]] || die "Sync-Ordner bitte als absoluten Pfad angeben"
  [[ "$sync_folder" =~ [[:space:]] ]] && die "Sync-Ordner ohne Leerzeichen im Pfad bitte"
  [ -d "$sync_folder" ] || die "$sync_folder fehlt – zuerst den Ordner (in Syncthing) anlegen"
  install -d -m 0755 "$dropin"
  case "$sync_folder" in
    /home/*|/root/*|/run/user/*)
      # ProtectHome=yes would hide it; tmpfs keeps the other home directories hidden and binds only this folder.
      printf '[Service]\nProtectHome=tmpfs\nBindPaths=%s\n' "$sync_folder" >"$dropin/sync-folder.conf" ;;
    *)
      printf '[Service]\nReadWritePaths=%s\n' "$sync_folder" >"$dropin/sync-folder.conf" ;;
  esac
  if command -v setfacl >/dev/null; then
    setfacl -R -m u:finksafe:rwX -m d:u:finksafe:rwX "$sync_folder"
    echo "✓ Sync-Ordner $sync_folder: Dienst darf hinein (ACL für finksafe)"
  else
    echo "! setfacl fehlt (Paket acl): dem Benutzer finksafe selbst Lese- und Schreibrechte auf $sync_folder geben"
  fi
fi

# --- start
systemctl daemon-reload
systemctl enable finksafe.service >/dev/null
systemctl restart finksafe.service
for _ in $(seq 1 50); do
  [ -S "$socket" ] && "$bin/finksafe-cli" status >/dev/null 2>&1 && break
  sleep 0.2
done
"$bin/finksafe-cli" status || die "Dienst antwortet nicht – journalctl -u finksafe"

cat <<EOF

✓ Finksafe läuft (systemctl status finksafe, Protokoll: journalctl -u finksafe).
Als Nächstes (als root oder Mitglied von finksafe-admin):
  finksafe-cli plugins
  finksafe-cli entry add <plugin> --name "…" --field url=https://… --secret token
  finksafe-cli key create <agent>          Schlüssel für den MCP-Server des Agenten (FINKSAFE_AGENT_KEY)
  MCP-Server für Agenten: node $share/mcp/finksafe-mcp.mjs
EOF
[ -n "$sync_folder" ] && echo "  finksafe-cli sync create $sync_folder   (oder sync join, wenn es den Verbund schon gibt)"
exit 0
