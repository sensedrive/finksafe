#!/usr/bin/env bash
# Builds build/Finksafe.app (app + broker + plugins, hardened runtime) and build/bin
# (plugin test runner, keychain probe).
#
# FINKSAFE_SIGN_IDENTITY: codesign identity (name or SHA-1). Default: the first "Developer ID Application"
# identity, else the first "Apple Development" identity, else ad-hoc ("-"). A stable identity keeps the vault
# readable across rebuilds; after a rebuild with another identity the app asks you to allow keychain access
# again ("Tresor freigeben …").
# FINKSAFE_TIMESTAMP=1: secure timestamp (needs network; required for notarization, set by release.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${FINKSAFE_SIGN_IDENTITY:-}"
LABEL="$IDENTITY"
if [ -z "$IDENTITY" ]; then
  IDENTITIES=$(security find-identity -v -p codesigning 2>/dev/null || true)
  LINE=$(grep -m1 '"Developer ID Application: ' <<<"$IDENTITIES" || grep -m1 '"Apple Development: ' <<<"$IDENTITIES" || true)
  if [ -n "$LINE" ]; then
    # Sign by SHA-1: a renewed certificate with the same name would make the name ambiguous.
    IDENTITY=$(awk '{print $2}' <<<"$LINE")
    LABEL=$(sed 's/.*"\(.*\)".*/\1/' <<<"$LINE")
  else
    IDENTITY="-"
    LABEL="ad-hoc"
  fi
fi
TIMESTAMP="--timestamp=none"
[ "${FINKSAFE_TIMESTAMP:-0}" = 1 ] && TIMESTAMP="--timestamp"

swift build -c release
BIN="$(swift build -c release --show-bin-path)"

APP="build/Finksafe.app"
rm -rf "$APP" build/bin
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/plugins" "$APP/Contents/Resources/toolbox" build/bin
cp Resources/Info.plist "$APP/Contents/Info.plist"

# Asset catalog (ADR 0008): AppIcon.icns and Assets.car with AccentColor. Images come from scripts/brand-icons.sh.
xcrun actool Resources/Assets.xcassets --compile "$APP/Contents/Resources" --platform macosx \
  --minimum-deployment-target 14.0 --app-icon AppIcon --accent-color AccentColor \
  --output-partial-info-plist build/assetcatalog-info.plist >/dev/null

cp "$BIN/Finksafe" "$BIN/finksafe-broker" "$BIN/finksafe-cli" "$APP/Contents/MacOS/"
cp plugins/*.json "$APP/Contents/Resources/plugins/"
cp toolbox/*.json "$APP/Contents/Resources/toolbox/"
cp "$BIN/finksafe-plugin-test" "$BIN/finksafe-keychain-probe" build/bin/

codesign --force --sign "$IDENTITY" --options runtime $TIMESTAMP --identifier de.finksmart.finksafe.broker "$APP/Contents/MacOS/finksafe-broker"
codesign --force --sign "$IDENTITY" --options runtime $TIMESTAMP --identifier de.finksmart.finksafe.cli "$APP/Contents/MacOS/finksafe-cli"
codesign --force --sign "$IDENTITY" --options runtime $TIMESTAMP --identifier de.finksmart.finksafe "$APP"
codesign --force --sign - --identifier de.finksmart.finksafe.plugin-test build/bin/finksafe-plugin-test
codesign --force --sign - --identifier de.finksmart.finksafe.probe build/bin/finksafe-keychain-probe
codesign --verify --strict --deep "$APP"
echo "built $APP (signed with: $LABEL)"
