#!/usr/bin/env bash
# Renders the app icons from design/brand/ (ADR 0008). The SVG source stays unchanged; a temporary copy only gets
# another visible area (viewBox). The generated images are checked in; a second run changes no file.
#
# Usage: scripts/brand-icons.sh [mac] [ios]   (default: all targets)
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v rsvg-convert >/dev/null 2>&1; then
  echo "brand-icons: rsvg-convert fehlt – brew install librsvg" >&2
  exit 1
fi

SOURCE="design/brand/finksafe-offen.svg"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Copies the source with another viewBox to $TMP/$2.svg.
with_viewbox() {
  local viewbox="$1" name="$2"
  sed "1s|viewBox=\"0 0 1024 1024\"|viewBox=\"$viewbox\"|" "$SOURCE" >"$TMP/$name.svg"
  grep -q "viewBox=\"$viewbox\"" "$TMP/$name.svg" || { echo "brand-icons: viewBox in $SOURCE nicht gefunden" >&2; exit 1; }
}

# Writes $2 only if the content differs, so a second run leaves the file untouched.
install_if_changed() {
  local new="$1" dest="$2"
  if [ -f "$dest" ] && cmp -s "$new" "$dest"; then
    return
  fi
  cp "$new" "$dest"
  echo "brand-icons: $dest"
}

# Mac: the tile (48…976) shrinks to Apple's grid, 824 of 1024 px with 100 px transparent margin.
mac() {
  local dir="Resources/Assets.xcassets/AppIcon.appiconset"
  mkdir -p "$dir"
  with_viewbox "-64.62 -64.62 1153.24 1153.24" mac
  local size
  for size in 16 32 64 128 256 512 1024; do
    rsvg-convert -w "$size" -h "$size" -o "$TMP/icon_$size.png" "$TMP/mac.svg"
    install_if_changed "$TMP/icon_$size.png" "$dir/icon_$size.png"
  done

  cat >"$TMP/Contents.json" <<'JSON'
{
  "images" : [
    {
      "filename" : "icon_16.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "16x16"
    },
    {
      "filename" : "icon_32.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "16x16"
    },
    {
      "filename" : "icon_32.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "32x32"
    },
    {
      "filename" : "icon_64.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "32x32"
    },
    {
      "filename" : "icon_128.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "128x128"
    },
    {
      "filename" : "icon_256.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "128x128"
    },
    {
      "filename" : "icon_256.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "256x256"
    },
    {
      "filename" : "icon_512.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "256x256"
    },
    {
      "filename" : "icon_512.png",
      "idiom" : "mac",
      "scale" : "1x",
      "size" : "512x512"
    },
    {
      "filename" : "icon_1024.png",
      "idiom" : "mac",
      "scale" : "2x",
      "size" : "512x512"
    }
  ],
  "info" : {
    "author" : "xcode",
    "version" : 1
  }
}
JSON
  install_if_changed "$TMP/Contents.json" "$dir/Contents.json"
}

# The App Store rejects an iPhone icon with alpha channel. rsvg-convert writes a fully opaque image as 8-bit RGB
# (PNG colour type 2, byte 25 of the file); anything else stops the script instead of checking in a broken icon.
require_rgb() {
  local color
  color=$(od -An -tu1 -j25 -N1 "$1" | tr -d ' ')
  [ "$color" = 2 ] || { echo "brand-icons: $1 hat einen Alphakanal (PNG-Farbtyp $color statt 2)" >&2; exit 1; }
}

# iPhone: the tile (48…976) fills all 1024 px; behind it a square in tile colour, so the corners stay opaque.
# Inner edge and badge stay. iOS rounds the corners itself.
ios() {
  local dir="ios/Finksafe/Assets.xcassets/AppIcon.appiconset"
  local tile="FFE8E8"
  with_viewbox "48 48 928 928" ios
  local backdrop="<rect x=\"48\" y=\"48\" width=\"928\" height=\"928\" fill=\"#$tile\"/>"
  sed "1s|>\$|>$backdrop|" "$TMP/ios.svg" >"$TMP/ios-backdrop.svg"
  grep -qF "$backdrop" "$TMP/ios-backdrop.svg" || { echo "brand-icons: Hintergrund nicht eingefügt" >&2; exit 1; }
  rsvg-convert -w 1024 -h 1024 -o "$TMP/AppIcon.png" "$TMP/ios-backdrop.svg"
  require_rgb "$TMP/AppIcon.png"
  install_if_changed "$TMP/AppIcon.png" "$dir/AppIcon.png"
}

TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(mac ios)
for target in "${TARGETS[@]}"; do
  case "$target" in
    mac) mac ;;
    ios) ios ;;
    *) echo "brand-icons: unbekanntes Ziel $target (mac, ios)" >&2; exit 1 ;;
  esac
done
