#!/usr/bin/env bash
# Sync Mac ↔ Linux end to end (docs/adr/0003, 0005): the Mac e2e broker and a Linux broker in Docker share a temporary
# folder; see scripts/sync-crossplatform-test.mjs for the checks. Prints only PASS/FAIL lines and counts, never a secret.
#   scripts/sync-crossplatform-test.sh [--build]
#     --build   build/Finksafe.app (scripts/build-app.sh) and the Linux binaries (scripts/linux-build.sh --no-test) first
# FINKSAFE_SWIFT_IMAGE overrides the Linux image (default swift:6.1-jammy, as scripts/linux-smoke.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  --build)
    scripts/build-app.sh >/dev/null
    scripts/linux-build.sh --no-test >/dev/null
    ;;
  "") ;;
  *) echo "unbekannte Option: $1" >&2; exit 64 ;;
esac
[ -x build/Finksafe.app/Contents/MacOS/finksafe-broker ] || { echo "build/Finksafe.app fehlt – scripts/build-app.sh oder --build" >&2; exit 66; }
exec node scripts/sync-crossplatform-test.mjs
