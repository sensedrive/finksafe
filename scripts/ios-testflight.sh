#!/usr/bin/env bash
# Builds the iPhone app (ios/) and uploads it to App Store Connect for TestFlight.
#
#   scripts/ios-testflight.sh            version from Resources/Info.plist (same as the Mac app), build = timestamp
#
# Needs the app record in App Store Connect (one-time, see scripts/setup-ios.sh) and either an App Store Connect API
# key (ASC_KEY_ID + ASC_ISSUER_ID, key file ASC_KEY_PATH or ~/.appstoreconnect/private_keys/AuthKey_<id>.p8; cloud
# signing, no Xcode login) or Xcode signed in with an Apple ID of team VFXBBQ3LQC. Signing is automatic: Xcode
# registers the bundle id with push and creates the distribution certificate on first use (-allowProvisioningUpdates).
set -euo pipefail
cd "$(dirname "$0")/.."

TEAM="${FINKSAFE_TEAM_ID:-VFXBBQ3LQC}"
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" Resources/Info.plist)
BUILD="${FINKSAFE_IOS_BUILD:-$(date -u +%Y%m%d%H%M)}"
OUT=ios/build/testflight
AUTH=(-allowProvisioningUpdates)
if [ -n "${ASC_KEY_ID:-}" ]; then
  : "${ASC_ISSUER_ID:?ASC_ISSUER_ID fehlt (App Store Connect › Benutzer und Zugriff › Integrationen)}"
  AUTH+=(-authenticationKeyPath "${ASC_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8}"
         -authenticationKeyID "$ASC_KEY_ID" -authenticationKeyIssuerID "$ASC_ISSUER_ID")
fi
# Xcode's export step needs the system rsync; Homebrew's rsync 3.x breaks it ("Copy failed").
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
ARCHIVE="$OUT/Finksafe.xcarchive"

PATH="$PATH:/opt/homebrew/bin" command -v xcodegen >/dev/null || { echo "xcodegen fehlt: brew install xcodegen" >&2; exit 1; }
(cd ios && xcodegen generate --quiet)
rm -rf "$OUT"
mkdir -p "$OUT"
xcodebuild -quiet -project ios/Finksafe.xcodeproj -scheme Finksafe -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$ARCHIVE" "${AUTH[@]}" \
  DEVELOPMENT_TEAM="$TEAM" MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="$BUILD" \
  archive
[ -d "$ARCHIVE" ] || { echo "Archiv fehlt – Ausgabe oben prüfen (Xcode-Konto angemeldet?)" >&2; exit 1; }

cat > "$OUT/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>app-store-connect</string>
  <key>destination</key><string>upload</string>
  <key>teamID</key><string>$TEAM</string>
  <key>signingStyle</key><string>automatic</string>
  <key>manageAppVersionAndBuildNumber</key><false/>
  <key>uploadSymbols</key><true/>
</dict>
</plist>
PLIST

xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportOptionsPlist "$OUT/ExportOptions.plist" \
  -exportPath "$OUT/export" "${AUTH[@]}"
echo "hochgeladen: Finksafe $VERSION ($BUILD) – erscheint nach der Verarbeitung (meist 5–15 Minuten) in TestFlight"
