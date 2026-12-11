#!/usr/bin/env bash
# Publishes a release: sets the version, builds and signs the app with Developer ID, runs the checks,
# notarizes and staples it, zips it with a SHA-256 file, tags, pushes and creates the GitHub release that
# running apps offer as update.
#
#   scripts/release.sh 0.3.0 "Kurze Beschreibung"      (notes: optional, default from git log)
#
# One-time setup: scripts/setup-notarization.sh (Developer ID certificate + notarytool keychain profile).
# FINKSAFE_SIGN_IDENTITY overrides the Developer ID identity, FINKSAFE_NOTARY_PROFILE the keychain profile
# (default finksafe-notary); ASC_KEY_ID + ASC_ISSUER_ID notarize with an App Store Connect API key instead. Installed apps only accept updates from the same team, so the vault stays
# readable after updating.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?usage: scripts/release.sh <version> [notes]}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be x.y.z" >&2; exit 1; }
TAG="v$VERSION"
git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 1; }
git rev-parse "$TAG" >/dev/null 2>&1 && { echo "$TAG exists" >&2; exit 1; }
REPOSITORY=$(/usr/libexec/PlistBuddy -c "Print :FinksafeUpdateRepository" Resources/Info.plist)

# Preflight before anything changes: signing identity and notary credentials.
NOTARY_PROFILE="${FINKSAFE_NOTARY_PROFILE:-finksafe-notary}"
# With an App Store Connect API key (ASC_KEY_ID + ASC_ISSUER_ID, key file ASC_KEY_PATH or the default path below)
# notarytool needs no keychain profile. Agents and other non-interactive shells use this: they cannot read or write
# the login keychain ("User interaction is not allowed"). Same variables as scripts/ios-testflight.sh.
if [ -n "${ASC_KEY_ID:-}" ]; then
  : "${ASC_ISSUER_ID:?ASC_ISSUER_ID missing}"
  NOTARY_AUTH=(--key "${ASC_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8}" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID")
  NOTARY_LABEL="App Store Connect key $ASC_KEY_ID"
else
  NOTARY_AUTH=(--keychain-profile "$NOTARY_PROFILE")
  NOTARY_LABEL="keychain profile $NOTARY_PROFILE"
fi
if [ -z "${FINKSAFE_SIGN_IDENTITY:-}" ]; then
  LINE=$(security find-identity -v -p codesigning | grep -m1 '"Developer ID Application: ') \
    || { echo "no Developer ID Application identity – run scripts/setup-notarization.sh" >&2; exit 1; }
  FINKSAFE_SIGN_IDENTITY=$(awk '{print $2}' <<<"$LINE")
  export FINKSAFE_SIGN_IDENTITY
fi
xcrun notarytool history "${NOTARY_AUTH[@]}" >/dev/null \
  || { echo "notary credentials ($NOTARY_LABEL) missing or invalid – run scripts/setup-notarization.sh or set ASC_KEY_ID/ASC_ISSUER_ID" >&2; exit 1; }

BUILD_NUMBER=$(( $(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" Resources/Info.plist) + 1 ))
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" -c "Set :CFBundleVersion $BUILD_NUMBER" Resources/Info.plist
# A failed release leaves the version untouched.
COMMITTED=0
trap '[ "$COMMITTED" = 1 ] || git checkout -q -- Resources/Info.plist' EXIT

FINKSAFE_TIMESTAMP=1 scripts/build-app.sh
swift test
build/bin/finksafe-plugin-test plugins
# grep -q beendet die Pipe früh, codesign stirbt an SIGPIPE und pipefail meldet dann Fehler: erst lesen, dann prüfen.
SIGNATURE=$(codesign -dv --verbose=2 build/Finksafe.app 2>&1)
grep -q '^Authority=Developer ID Application: ' <<<"$SIGNATURE" \
  || { echo "release must be signed with a Developer ID Application certificate" >&2; exit 1; }

NOTARY_ARCHIVE="build/Finksafe-$VERSION-notary.zip"
ditto -c -k --keepParent build/Finksafe.app "$NOTARY_ARCHIVE"
echo "notarizing (usually a few minutes) …"
RESULT=$(xcrun notarytool submit "$NOTARY_ARCHIVE" "${NOTARY_AUTH[@]}" --wait --output-format json) || true
rm -f "$NOTARY_ARCHIVE"
STATUS=$(plutil -extract status raw -o - - <<<"$RESULT" 2>/dev/null || echo "failed")
if [ "$STATUS" != "Accepted" ]; then
  echo "notarization: $STATUS" >&2
  SUBMISSION=$(plutil -extract id raw -o - - <<<"$RESULT" 2>/dev/null || true)
  [ -n "$SUBMISSION" ] && xcrun notarytool log "$SUBMISSION" "${NOTARY_AUTH[@]}" >&2
  exit 1
fi
xcrun stapler staple -q build/Finksafe.app
codesign --verify --strict --deep build/Finksafe.app
spctl --assess --type execute build/Finksafe.app

ARCHIVE="build/Finksafe-$VERSION.zip"
rm -f "$ARCHIVE" "$ARCHIVE.sha256"
ditto -c -k --keepParent build/Finksafe.app "$ARCHIVE"
(cd build && shasum -a 256 "Finksafe-$VERSION.zip" > "Finksafe-$VERSION.zip.sha256")

NOTES="${2:-$(git log --pretty='- %s' "$(git describe --tags --abbrev=0 2>/dev/null || git rev-list --max-parents=0 HEAD)"..HEAD)}"
git commit -q -am "Release $VERSION"
COMMITTED=1
git tag -a "$TAG" -m "Finksafe $VERSION"
git push -q origin HEAD "$TAG"
gh release create "$TAG" "$ARCHIVE" "$ARCHIVE.sha256" --repo "$REPOSITORY" --title "Finksafe $VERSION" --notes "$NOTES"
echo "released $TAG"
