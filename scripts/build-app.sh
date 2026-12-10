#!/usr/bin/env bash
# Builds build/Finksafe.app (app + broker + plugins, hardened runtime) and build/bin
# (plugin test runner, keychain probe).
#
# FINKSAFE_SIGN_IDENTITY: codesign identity. Default: the first "Apple Development" identity,
# else ad-hoc ("-"). A stable identity keeps the vault readable across rebuilds; after an
# ad-hoc rebuild the app asks you to allow keychain access again ("Tresor freigeben …").
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${FINKSAFE_SIGN_IDENTITY:-}"
if [ -z "$IDENTITY" ]; then
  IDENTITY=$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' | head -1)
  IDENTITY="${IDENTITY:--}"
fi

swift build -c release
BIN="$(swift build -c release --show-bin-path)"

APP="build/Finksafe.app"
rm -rf "$APP" build/bin
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/plugins" build/bin
cp Resources/Info.plist "$APP/Contents/Info.plist"
cp "$BIN/Finksafe" "$BIN/finksafe-broker" "$APP/Contents/MacOS/"
cp plugins/*.json "$APP/Contents/Resources/plugins/"
cp "$BIN/finksafe-plugin-test" "$BIN/finksafe-keychain-probe" build/bin/

codesign --force --sign "$IDENTITY" --options runtime --identifier de.finksmart.finksafe.broker "$APP/Contents/MacOS/finksafe-broker"
codesign --force --sign "$IDENTITY" --options runtime --identifier de.finksmart.finksafe "$APP"
codesign --force --sign - --identifier de.finksmart.finksafe.plugin-test build/bin/finksafe-plugin-test
codesign --force --sign - --identifier de.finksmart.finksafe.probe build/bin/finksafe-keychain-probe
codesign --verify --strict --deep "$APP"
echo "built $APP (signed with: $IDENTITY)"
