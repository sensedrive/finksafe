#!/usr/bin/env bash
# Linux smoke test (ADR 0005) in Docker, without systemd: the broker runs as system user `finksafe` (supplementary
# group finksafe-admin, like the unit), its vault key comes from a credentials directory, finksafe-cli talks to the
# admin socket as root and as a group member, an agent uses the request channel with its agent key.
# Prints only booleans and counts – never a secret.
#   scripts/linux-smoke.sh [--no-build]
set -euo pipefail

image="${FINKSAFE_SWIFT_IMAGE:-swift:6.1-jammy}"

if [ "${1:-}" != "--inside" ]; then
  cd "$(dirname "$0")/.."
  [ "${1:-}" = "--no-build" ] || scripts/linux-build.sh --no-test >/dev/null
  arch="$(docker run --rm "$image" uname -m)"
  report="$(mktemp -d)"
  trap 'rm -rf "$report"' EXIT
  status=0
  docker run --rm -v "$PWD":/src:ro -v "$PWD/build/linux/$arch":/bins:ro -v "$report":/report "$image" \
    bash /src/scripts/linux-smoke.sh --inside || status=$?
  pass="$(cat "$report/pass" 2>/dev/null || echo 0)"
  failed="$(cat "$report/fail" 2>/dev/null || echo 1)"
  # The QR code of `remote enroll` is decoded with the e2e reader (Node) on the host.
  if command -v node >/dev/null && [ -s "$report/qr.txt" ]; then
    if node --input-type=module -e "
      import { decodeTerminalQR } from '$PWD/Tests/e2e/terminal-qr.mjs';
      import fs from 'node:fs';
      const text = decodeTerminalQR(fs.readFileSync('$report/qr.txt', 'utf8'));
      process.exit(text === fs.readFileSync('$report/qr-url.txt', 'utf8').trim() ? 0 : 1);"; then
      echo "PASS  QR-Code von remote enroll ist lesbar und enthält den Einrichtungslink"
      pass=$((pass + 1))
    else
      echo "FAIL  QR-Code von remote enroll ist lesbar und enthält den Einrichtungslink"
      failed=$((failed + 1))
    fi
  fi
  echo "Linux-Smoke: $pass bestanden, $failed fehlgeschlagen"
  [ "$status" = 0 ] && [ "$failed" = 0 ]
  exit
fi

# ---------------------------------------------------------------- inside the container (root)

# shellcheck source=scripts/linux-test-lib.sh
. /src/scripts/linux-test-lib.sh
finish() {
  echo "$pass" >/report/pass
  echo "$failed" >/report/fail
  [ -n "${broker:-}" ] && kill "$broker" 2>/dev/null
  [ -n "${broker2:-}" ] && kill "$broker2" 2>/dev/null
  [ -n "${mock:-}" ] && kill "$mock" 2>/dev/null
  return 0
}
trap finish EXIT

socket=/run/finksafe/admin.sock
credentials=/run/credentials/finksafe.service

# Layout as installed by scripts/install-linux.sh.
install -m 0755 /bins/finksafe-broker /bins/finksafe-cli /usr/local/bin/
install -d -m 0755 /usr/local/share/finksafe/plugins /usr/local/share/finksafe/toolbox
install -m 0644 /src/toolbox/*.json /usr/local/share/finksafe/toolbox/
install -m 0644 /src/plugins/*.json /src/Tests/e2e/plugins/e2e-bearer.json /usr/local/share/finksafe/plugins/
groupadd --system finksafe-admin
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group finksafe
useradd -M alice
usermod -aG finksafe-admin alice
useradd -M mallory
install -d -m 0700 -o finksafe -g finksafe /var/lib/finksafe
install -d -m 0755 -o finksafe -g finksafe /run/finksafe
install -d -m 0500 -o finksafe -g finksafe "$credentials"
head -c 32 /dev/urandom >"$credentials/vault-key"
head -c 32 /dev/urandom >/tmp/other-key
head -c 16 /dev/urandom >/tmp/short-key
chown finksafe:finksafe "$credentials/vault-key" /tmp/other-key /tmp/short-key
chmod 0400 "$credentials/vault-key" /tmp/other-key /tmp/short-key

admin_gid="$(getent group finksafe-admin | cut -d: -f3)"
# Like User=finksafe + SupplementaryGroups=finksafe-admin + LoadCredentialEncrypted= in the unit.
run_broker() { # extra broker options…
  : >/tmp/broker.log
  setpriv --reuid=finksafe --regid=finksafe --groups="$admin_gid" --inh-caps=-all \
    env CREDENTIALS_DIRECTORY="$credentials" /usr/local/bin/finksafe-broker "$@" >>/tmp/broker.log 2>&1 &
  broker=$!
  for _ in $(seq 1 100); do
    grep -q "ready, admin socket" /tmp/broker.log && return 0
    kill -0 "$broker" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}
stop_broker() {
  kill "$broker" 2>/dev/null || true
  wait "$broker" 2>/dev/null || true
  broker=
}

start_mock

# --- start-up
check "Broker startet ohne Tresorschlüssel nicht (Exit 78)" exit_code 78 \
  setpriv --reuid=finksafe --regid=finksafe --groups="$admin_gid" /usr/local/bin/finksafe-broker
check "Broker startet mit falsch langem Schlüssel nicht (Exit 78)" exit_code 78 \
  setpriv --reuid=finksafe --regid=finksafe --groups="$admin_gid" /usr/local/bin/finksafe-broker --vault-key-file /tmp/short-key
check "Broker startet als finksafe mit Schlüssel aus \$CREDENTIALS_DIRECTORY" run_broker
check "Admin-Socket hat 0660 und Gruppe finksafe-admin" test "$(stat -c '%a %G %U' "$socket")" = "660 finksafe-admin finksafe"
check "Broker läuft ohne Root (uid finksafe)" test "$(stat -c '%U' "/proc/$broker")" = "finksafe"

# --- administration
check "finksafe-cli status als root" cli status
check "finksafe-cli status als alice (Gruppe finksafe-admin)" as alice /usr/local/bin/finksafe-cli status
check "Geheimnis als --field wird abgelehnt" exit_code 64 as alice /usr/local/bin/finksafe-cli entry add e2e-bearer --name "Mock API" --field "token=x"
check "entry add (Geheimnis über --stdin)" as alice /usr/local/bin/finksafe-cli entry add e2e-bearer --name "Mock API" \
  --field url=http://127.0.0.1:47144 --stdin <<<"$token"
shown="$(as alice /usr/local/bin/finksafe-cli entry show mock-api || true)"
check "entry show zeigt das Geheimnis nur als ••••" contains "$shown" "API-Token: ••••"
check "entry show enthält das Geheimnis nicht" lacks "$shown" "$token"
created="$(as alice /usr/local/bin/finksafe-cli key create smoke-agent || true)"
agent_key="$(awk '$1 ~ /^fsk_/ {print $1}' <<<"$created")"
check "key create gibt den Agentenschlüssel einmal aus" test "${agent_key:0:4}" = "fsk_"
check "key list zeigt den Schlüssel nicht" lacks "$(cli key list)" "$agent_key"
check "copy_secret über den Admin-Socket verweigert" contains \
  "$(printf '%s\n' '{"op":"copy_secret","id":"mock-api","field":"token"}' | python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/finksafe/admin.sock"); s.sendall(sys.stdin.buffer.read())
print(s.recv(65536).decode())')" '"error":"not_allowed"'

# --- agent → approval → call
request() { printf '{"op":"request","entry":"mock-api","method":"GET","path":"%s","agent":{"client":"smoke","key":"%s"}}' "$1" "$agent_key" | agent; }
check "Agent ohne Freigabe: request → locked" test "$(request /v1/echo | field status)" = "locked"
check "remote_admin über den Anfragekanal ist auf Linux gesperrt" test \
  "$(printf '%s' '{"op":"remote_admin","action":"setup","host":"x.example.ts.net"}' | agent | field status)" = "invalid_request"
asked="$(printf '{"op":"request_access","entries":["mock-api"],"minutes":30,"reason":"Smoke","wait_seconds":0,"agent":{"client":"smoke","key":"%s"}}' "$agent_key" | agent || true)"
request_id="$(field request_id <<<"$asked" || true)"
check "request_access → pending (Freigabe nötig)" test "$(field status <<<"$asked")" = "pending"
check "finksafe-cli requests zeigt die Anfrage" contains "$(as alice /usr/local/bin/finksafe-cli requests)" "$request_id"
check "finksafe-cli approve --minutes 5" as alice /usr/local/bin/finksafe-cli approve "$request_id" --minutes 5
answered="$(request /v1/echo || true)"
check "Agent nach Freigabe: request → ok, HTTP 200" test "$(field status <<<"$answered")/$(field http_status <<<"$answered")" = "ok/200"
check "Antwort geschwärzt (redacted ≥ 1)" test "$(field redacted <<<"$answered")" -ge 1
check "Antwort enthält das Geheimnis nicht" lacks "$answered" "$token"
check "finksafe-cli grants zeigt die Freigabe von alice" contains "$(cli grants)" "finksafe-cli (alice)"
audit_text="$(cli audit --limit 20 || true)"
check "Audit: approve_request durch alice" contains "$audit_text" "alice  approve_request"
check "Audit: Prüfkette intakt" contains "$audit_text" "Prüfkette intakt"
check "finksafe-cli lock" cli lock
check "Nach lock: request → locked" test "$(request /v2/account | field status)" = "locked"

# --- Not-Aus (ADR 0009): auslösen, durchsetzen, über einen Neustart halten, aufheben
unlock() { # [port] → reply
  printf '{"op":"unlock","agent_key":"%s","agent":{"client":"smoke","key":"%s"}}' "$agent_key" "$agent_key" | agent_at "${1:-47123}"
}
admin_json() { # [socket] – control request as root on the admin socket → reply
  python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1] if len(sys.argv) > 1 else "/run/finksafe/admin.sock")
s.sendall(sys.stdin.buffer.read() + b"\n")
data = b""
while b"\n" not in data:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.split(b"\n")[0].decode())' "$@"
}
stop_sentence="Not-Aus aktiv: Finksafe ist auf allen Instanzen gesperrt, bis ein Mensch ihn aufhebt."
check "Not-Aus: vorher nicht aktiv" contains "$(cli notaus)" "Not-Aus: nicht aktiv"
check "Not-Aus: unlock mit Agentenschlüssel geht vorher" test "$(unlock | field status)" = "unlocked"
check "Not-Aus: Agent hat vorher Zugriff (request → ok)" test "$(request /v2/account | field status)" = "ok"
cli lock >/dev/null
waiting="$(printf '{"op":"request_access","entries":["mock-api"],"minutes":5,"reason":"Smoke","wait_seconds":0,"agent":{"client":"smoke","name":"wartend"}}' | agent || true)"
waiting_id="$(field request_id <<<"$waiting" || true)"
check "Not-Aus: offene Anfrage vorher" test "$(field status <<<"$waiting")" = "pending"
check "Not-Aus: unlock gibt wieder frei" test "$(unlock | field status)" = "unlocked"
check "Not-Aus ohne Bestätigung (kein Terminal, kein --yes) bricht ab" exit_code 1 as alice /usr/local/bin/finksafe-cli notaus trigger </dev/null
check "Not-Aus auslösen: finksafe-cli notaus trigger --yes (alice)" as alice /usr/local/bin/finksafe-cli notaus trigger --yes
shown="$(cli notaus || true)"
check "finksafe-cli notaus: aktiv, mit Zeit und Gerät" contains "$shown" "Not-Aus aktiv seit .*, ausgelöst laut .* über Terminal"
check "finksafe-cli status nennt den Not-Aus" contains "$(cli status)" "Not-Aus: AKTIV"
check "Not-Aus: laufende Freigabe beendet (request → emergency_stop)" test "$(request /v1/echo | field status)" = "emergency_stop"
check "Not-Aus: offene Anfrage abgelehnt" contains "$(cli requests)" "Keine offenen Anfragen."
waited="$(printf '{"op":"request_access","request_id":"%s","wait_seconds":0,"agent":{"client":"smoke"}}' "$waiting_id" | agent || true)"
check "Not-Aus: wartender Agent bekommt emergency_stop" test "$(field status <<<"$waited")" = "emergency_stop"
refused="$(unlock || true)"
check "Not-Aus: unlock mit gültigem Agentenschlüssel → emergency_stop" test "$(field status <<<"$refused")" = "emergency_stop"
check "Not-Aus: … mit dem erklärenden Satz" test "$(field message <<<"$refused")" = "$stop_sentence"
asked="$(printf '{"op":"request_access","entries":["mock-api"],"minutes":5,"wait_seconds":0,"agent":{"client":"smoke","key":"%s"}}' "$agent_key" | agent || true)"
check "Not-Aus: request_access → emergency_stop" test "$(field status <<<"$asked")" = "emergency_stop"
check "Not-Aus: request_access legt keine Anfrage an" contains "$(cli requests)" "Keine offenen Anfragen."
check "Not-Aus: check_login → emergency_stop" test \
  "$(printf '{"op":"check_login","entry":"mock-api","agent":{"client":"smoke","key":"%s"}}' "$agent_key" | agent | field status)" = "emergency_stop"
check "Not-Aus: list_entries antwortet mit emergency_stop: true" test \
  "$(printf '%s' '{"op":"list_entries","agent":{"client":"smoke"}}' | agent | field emergency_stop)" = "True"
check "Not-Aus: grant über den Steuerkanal abgewiesen" test "$(printf '%s' '{"op":"grant","seconds":60}' | admin_json | field error)" = "emergency_stop"
check "Not-Aus: finksafe-cli approve abgewiesen" exit_code 1 as alice /usr/local/bin/finksafe-cli approve "$waiting_id"
check "Not-Aus: lock geht weiter" cli lock
check "Not-Aus: notaus trigger ein zweites Mal ändert nichts" contains "$(cli notaus trigger --yes)" "schon aktiv"
audit_text="$(cli audit --limit 40 || true)"
check "Audit: notaus beim Auslösen (alice, über Terminal)" contains "$audit_text" "alice  notaus  ausgelöst laut .* über Terminal"
check "Audit: abgewiesener unlock mit emergency_stop" contains "$audit_text" "unlock  smoke-agent  → emergency_stop"
check "Audit: offene Anfrage durch den Not-Aus abgelehnt" contains "$audit_text" "Not-Aus  deny_request .*→ emergency_stop"
check "Audit: finksafe-cli approve mit emergency_stop abgewiesen" contains "$audit_text" "alice  approve_request  .*→ emergency_stop"
stop_broker
check "Not-Aus: Neustart" run_broker
check "Not-Aus: nach dem Neustart weiter aktiv" contains "$(cli notaus)" "Not-Aus aktiv seit"
check "Not-Aus: nach dem Neustart unlock weiter abgewiesen" test "$(unlock | field status)" = "emergency_stop"
check "Not-Aus aufheben: finksafe-cli notaus lift --yes (alice)" as alice /usr/local/bin/finksafe-cli notaus lift --yes
check "Not-Aus: aufgehoben" contains "$(cli notaus)" "Not-Aus: nicht aktiv"
check "Not-Aus: Aufheben öffnet nichts (request → locked)" test "$(request /v2/account | field status)" = "locked"
check "Not-Aus: nach dem Aufheben gibt unlock wieder frei" test "$(unlock | field status)" = "unlocked"
check "Audit: notaus_lift beim Aufheben" contains "$(cli audit --limit 10 || true)" "alice  notaus_lift  aufgehoben laut"
check "finksafe-cli lock" cli lock

# --- remote setup + enrollment QR (decoded on the host)
check "remote setup ohne Tailscale (--no-serve)" cli remote setup --host smoke.tail0000.ts.net --no-serve
enroll="$(cli remote enroll || true)"
grep -o 'https://[^ ]*/enroll/[^ ]*' <<<"$enroll" | head -n 1 >/report/qr-url.txt
printf '%s\n' "$enroll" >/report/qr.txt
check "remote enroll gibt Link und QR-Code aus" test -s /report/qr-url.txt
check "sync status über den Admin-Socket" cli sync status

# --- outsiders
outsider="$(as mallory /usr/local/bin/finksafe-cli status 2>&1 || true)"
check "mallory (nicht in der Gruppe): Socket verweigert" contains "$outsider" "Kein Zugriff"
chmod 0666 "$socket"
outsider="$(as mallory /usr/local/bin/finksafe-cli status 2>&1 || true)"
chmod 0660 "$socket"
check "mallory trotz offenem Socket: Peer-Prüfung (SO_PEERCRED) verweigert" contains "$outsider" "Kein Zugriff"
check "Broker protokolliert die verweigerte uid" grep -q "refused uid $(id -u mallory)" /tmp/broker.log

# --- vault file
vault=/var/lib/finksafe/vault.fsv
check "Tresordatei: FSV1, 0600, Besitzer finksafe" test "$(head -c 4 "$vault")/$(stat -c '%a %U' "$vault")" = "FSV1/600 finksafe"
check "Tresordatei enthält das Geheimnis nicht im Klartext" test "$(grep -c -a -F "$token" "$vault" || true)" = 0
check "Tresordatei enthält auch Eintragsnamen nicht im Klartext" test "$(grep -c -a -F "Mock API" "$vault" || true)" = 0
check "Broker-Log und Audit-Log enthalten das Geheimnis nicht" test \
  "$(cat /tmp/broker.log /var/lib/finksafe/audit.jsonl | grep -c -a -F -e "$token" -e "$agent_key" || true)" = 0
check "Audit-Log ist nur für finksafe lesbar" test "$(stat -c '%a %U' /var/lib/finksafe/audit.jsonl)" = "600 finksafe"
stop_broker
check "Neustart mit fremdem Schlüssel" run_broker --vault-key-file /tmp/other-key
check "… Tresor ist ohne den richtigen Schlüssel nicht lesbar" contains "$(cli status)" "NICHT lesbar"
stop_broker
check "Neustart mit dem richtigen Schlüssel" run_broker
check "… Eintrag ist noch da" contains "$(cli entry list)" "mock-api"
check "… Agentenschlüssel gilt noch, Freigaben nicht" test "$(request /v2/account | field status)" = "locked"
check "entry delete --yes" cli entry delete mock-api --yes
check "key revoke" cli key revoke "$(cli key list | awk '{print $1}' | head -n 1)"

# --- Not-Aus direkt im Tailnet (ADR 0010): zwei Broker mit gemeinsamem Sync-Ordner und ein Software-iPhone.
# Broker A läuft mit dem Testprofil (eigene Ports 47133/47134, eigener Zustand und Admin-Socket); Broker B ist der
# bisherige. Ohne Tailscale leitet --notaus-endpoints (nur im Testprofil) die Adresse von B auf 127.0.0.1:47125.
socket2=/run/finksafe2/admin.sock
cli2() { FINKSAFE_ADMIN_SOCKET="$socket2" /usr/local/bin/finksafe-cli "$@"; }
phone() { python3 /src/Tests/e2e/soft-iphone.py "$@"; }
page_a=http://127.0.0.1:47134
page_b=http://127.0.0.1:47125
install -d -m 0700 -o finksafe -g finksafe /var/lib/finksafe2 /var/lib/finksafe-sync
install -d -m 0755 -o finksafe -g finksafe /run/finksafe2
head -c 32 /dev/urandom >/tmp/vault-key-2
chown finksafe:finksafe /tmp/vault-key-2
chmod 0400 /tmp/vault-key-2
origin_b="$(admin_json <<<'{"op":"status"}' | field remote.origin || true)"
run_broker2() {
  : >/tmp/broker2.log
  setpriv --reuid=finksafe --regid=finksafe --groups="$admin_gid" --inh-caps=-all \
    /usr/local/bin/finksafe-broker --profile e2e --run-id smoke2 --state-dir /var/lib/finksafe2 --admin-socket "$socket2" \
    --vault-key-file /tmp/vault-key-2 --notaus-endpoints "$origin_b=$page_b" >>/tmp/broker2.log 2>&1 &
  broker2=$!
  for _ in $(seq 1 100); do
    grep -q "ready, admin socket" /tmp/broker2.log && return 0
    kill -0 "$broker2" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}
unlock_at() { unlock "$1" | field status; }
wait_unlock() { # port, expected status, seconds
  local deadline=$((SECONDS + $3))
  while [ "$SECONDS" -lt "$deadline" ]; do
    [ "$(unlock_at "$1" || true)" = "$2" ] && return 0
    sleep 0.2
  done
  [ "$(unlock_at "$1" || true)" = "$2" ]
}
sync_both() { cli sync now >/dev/null && cli2 sync now >/dev/null && cli sync now >/dev/null && cli2 sync now >/dev/null; }
post_notaus() { # body → HTTP status of B's POST /api/notaus
  python3 -c '
import sys, urllib.request, urllib.error
request = urllib.request.Request(sys.argv[1] + "/api/notaus", data=sys.stdin.buffer.read(), method="POST",
                                 headers={"Content-Type": "application/json"})
try:
    print(urllib.request.urlopen(request, timeout=10).status)
except urllib.error.HTTPError as error:
    print(error.code)' "$page_b"
}

check "Zwei Broker: Broker A (Testprofil, eigene Ports) startet" run_broker2
check "Zwei Broker: Fernfreigabe auf A eingerichtet" cli2 remote setup --host smoke-a.tail0000.ts.net --no-serve
check "Zwei Broker: B legt den Verbund im gemeinsamen Ordner an" cli sync create /var/lib/finksafe-sync --name "Smoke B"
check "Zwei Broker: A bittet um Beitritt" cli2 sync join /var/lib/finksafe-sync --name "Smoke A"
id_a="$(cli2 sync status | awk '/\(dieses\)/ {print $NF; exit}')"
id_b="$(cli sync status | awk '/\(dieses\)/ {print $NF; exit}')"
check "Zwei Broker: B lässt A zu" cli sync approve "$id_a"
created="$(cli key create notaus-agent || true)"
agent_key="$(awk '$1 ~ /^fsk_/ {print $1}' <<<"$created")"
check "Zwei Broker: Abgleich in beide Richtungen" sync_both
pair_url="$(admin_json "$socket2" <<<'{"op":"remote_pair"}' | field pair_url || true)"
check "Software-iPhone koppelt sich mit A" phone pair /tmp/phone.json "$page_a" "$pair_url"
sync_both
check "Zwei Broker: unlock mit Agentenschlüssel geht vorher an A und B" test "$(unlock_at 47133)/$(unlock_at 47123)" = "unlocked/unlocked"
cli lock >/dev/null
cli2 lock >/dev/null
shown="$(phone call /tmp/phone.json "$page_a" status || true)"
check "iPhone-status: Not-Aus nicht aktiv, B mit Name, Plattform und Adresse" python3 -c '
import json, sys
notaus = json.loads(sys.argv[1])["notaus"]
b = [i for i in notaus["instances"] if i["id"] == sys.argv[2]][0]
assert notaus["active"] is False and b["name"] == "Smoke B" and b["platform"] == "linux" and b["origin"] == sys.argv[3]' "$shown" "$id_b" "$origin_b"
check "notaus_lift mit dem Gerätschlüssel → wrong_key" test "$(phone call /tmp/phone.json "$page_a" notaus_lift | field error)" = "wrong_key"
check "Software-iPhone löst den Not-Aus an A aus (Gerätschlüssel)" test \
  "$(phone call /tmp/phone.json "$page_a" notaus | field status)" = "triggered"
check "Direkter Weg: B weist unlock innerhalb von 5 Sekunden ab" wait_unlock 47123 emergency_stop 5
check "… A weist unlock ab" test "$(unlock_at 47133)" = "emergency_stop"
check "… B hat ihn über den direkten Weg übernommen" grep -q "emergency stop taken over (direct)" /tmp/broker.log
shown="$(admin_json "$socket2" <<<'{"op":"status"}' || true)"
check "… B steht in der Liste von A als bestätigt" python3 -c '
import json, sys
notaus = json.loads(sys.argv[1])["notaus"]
assert [i for i in notaus["instances"] if i["id"] == sys.argv[2]][0]["confirmed"] is True' "$shown" "$id_b"
shown="$(phone call /tmp/phone.json "$page_a" status || true)"
check "iPhone-status: Not-Aus mit Zeit, Gerät, über iPhone und den Instanzen samt Stand" python3 -c '
import json, sys
notaus = json.loads(sys.argv[1])["notaus"]
assert notaus["active"] is True and notaus["time"] and notaus["device_name"] == "Smoke A" and notaus["via"] == "iphone"
assert {i["name"]: i["confirmed"] for i in notaus["instances"]} == {"Smoke A": True, "Smoke B": True}' "$shown"
check "Audit von B: übernommen, ausgelöst laut Smoke A" contains "$(cli audit --limit 5 || true)" "Not-Aus  notaus  übernommen, ausgelöst laut Smoke A"
audit_lines="$(wc -l </var/lib/finksafe/audit.jsonl)"
check "POST /api/notaus ohne Tresorschlüssel des Verbunds → 403" test \
  "$(printf '{"v":1,"key_id":"%s","box":"%s"}' "abc" "$(head -c 80 /dev/urandom | base64 -w0)" | post_notaus)" = 403
check "POST /api/notaus mit Unsinn → 403" test "$(printf 'kein json' | post_notaus)" = 403
check "… und nichts davon im Protokoll von B" test "$(wc -l </var/lib/finksafe/audit.jsonl)" = "$audit_lines"
check "notaus_lift mit dem Freigabeschlüssel an A" test \
  "$(phone call /tmp/phone.json "$page_a" notaus_lift --key approval | field status)" = "lifted"
check "Nach dem Aufheben: B gibt wieder frei" wait_unlock 47123 unlocked 5
check "… A gibt wieder frei" test "$(unlock_at 47133)" = "unlocked"
cli lock >/dev/null
cli2 lock >/dev/null
check "iPhone löst direkt an B aus, das es nur aus dem Sync kennt" test \
  "$(phone call /tmp/phone.json "$page_b" notaus | field status)" = "triggered"
check "… B weist unlock ab" test "$(unlock_at 47123)" = "emergency_stop"
check "… und hebt ihn dort mit dem Freigabeschlüssel auf" test \
  "$(phone call /tmp/phone.json "$page_b" notaus_lift --key approval | field status)" = "lifted"
sync_both
check "… nach dem Abgleich sind A und B frei" test "$(unlock_at 47123)/$(unlock_at 47133)" = "unlocked/unlocked"
cli lock >/dev/null
cli2 lock >/dev/null
# Third pass: B is off while A triggers; it locks on its first sync after the start.
stop_broker
check "B aus: iPhone löst an A aus" test "$(phone call /tmp/phone.json "$page_a" notaus | field status)" = "triggered"
check "… A erreicht B nicht und versucht es nicht erneut" python3 -c '
import re, sys, time
for _ in range(80):
    if re.search(r"sent directly: 0 of 1 instances confirmed", open("/tmp/broker2.log").read()): sys.exit(0)
    time.sleep(0.1)
sys.exit(1)'
check "B startet wieder" run_broker
check "… und sperrt beim ersten Abgleich nach dem Start" wait_unlock 47123 emergency_stop 20
check "… übernommen aus dem Sync-Ordner" grep -q "emergency stop taken over (sync)" /tmp/broker.log
check "Aufheben an A mit dem Freigabeschlüssel" test \
  "$(phone call /tmp/phone.json "$page_a" notaus_lift --key approval | field status)" = "lifted"
check "… B gibt danach wieder frei" wait_unlock 47123 unlocked 5
check "Broker-Logs beider Broker enthalten den Agentenschlüssel nicht" test \
  "$(cat /tmp/broker.log /tmp/broker2.log | grep -c -a -F "$agent_key" || true)" = 0
kill "$broker2" 2>/dev/null || true
wait "$broker2" 2>/dev/null || true
broker2=

echo "inside: $pass bestanden, $failed fehlgeschlagen"
[ "$failed" = 0 ]
