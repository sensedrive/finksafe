#!/usr/bin/env bash
# Publishes a release: sets the version, builds and signs the app, runs the checks, zips it with a
# SHA-256 file, tags, pushes and creates the GitHub release that running apps offer as update.
#
#   scripts/release.sh 0.3.0 "Kurze Beschreibung"      (notes: optional, default from git log)
#
# The app must be signed with the same identity as before (make build picks the first
# "Apple Development" identity, FINKSAFE_SIGN_IDENTITY overrides). Installed apps only accept
# updates from the same team, so the vault stays readable after updating.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?usage: scripts/release.sh <version> [notes]}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be x.y.z" >&2; exit 1; }
TAG="v$VERSION"
git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 1; }
git rev-parse "$TAG" >/dev/null 2>&1 && { echo "$TAG exists" >&2; exit 1; }
REPOSITORY=$(/usr/libexec/PlistBuddy -c "Print :FinksafeUpdateRepository" Resources/Info.plist)

BUILD_NUMBER=$(( $(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" Resources/Info.plist) + 1 ))
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" -c "Set :CFBundleVersion $BUILD_NUMBER" Resources/Info.plist

scripts/build-app.sh
swift test
build/bin/finksafe-plugin-test plugins
[ -n "$(codesign -dv build/Finksafe.app 2>&1 | sed -n 's/^TeamIdentifier=\(.*\)/\1/p' | grep -v 'not set')" ] \
  || { echo "release must be signed with a developer certificate (not ad-hoc)" >&2; exit 1; }

ARCHIVE="build/Finksafe-$VERSION.zip"
rm -f "$ARCHIVE" "$ARCHIVE.sha256"
ditto -c -k --keepParent build/Finksafe.app "$ARCHIVE"
(cd build && shasum -a 256 "Finksafe-$VERSION.zip" > "Finksafe-$VERSION.zip.sha256")

NOTES="${2:-$(git log --pretty='- %s' "$(git describe --tags --abbrev=0 2>/dev/null || git rev-list --max-parents=0 HEAD)"..HEAD)}"
git commit -q -am "Release $VERSION"
git tag -a "$TAG" -m "Finksafe $VERSION"
git push -q origin HEAD "$TAG"
gh release create "$TAG" "$ARCHIVE" "$ARCHIVE.sha256" --repo "$REPOSITORY" --title "Finksafe $VERSION" --notes "$NOTES"
echo "released $TAG"
