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

# Writes PNG $1 (8-bit RGB or RGBA; rsvg-convert picks RGB only for fully opaque images in some versions) as RGB to $2,
# composited over $3 (hex, e.g. FFE8E8). The App Store rejects an iPhone icon with alpha channel. Python standard library only.
flatten_png() {
  command -v python3 >/dev/null 2>&1 || { echo "brand-icons: python3 fehlt – xcode-select --install" >&2; exit 1; }
  python3 - "$1" "$2" "$3" <<'PY'
import struct, sys, zlib

src, dest, bg = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
data = open(src, "rb").read()
assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
pos, idat, ihdr = 8, b"", None
while pos < len(data):
    length, kind = struct.unpack(">I4s", data[pos:pos + 8])
    body = data[pos + 8:pos + 8 + length]
    if kind == b"IHDR":
        ihdr = struct.unpack(">IIBBBBB", body)
    elif kind == b"IDAT":
        idat += body
    pos += 12 + length
width, height, depth, color, _, _, interlace = ihdr
assert depth == 8 and color in (2, 6) and interlace == 0, "expected 8-bit RGB(A), not interlaced: %r" % (ihdr,)

bpp = 4 if color == 6 else 3
raw, stride = zlib.decompress(idat), width * bpp
prev, out, i = bytearray(stride), bytearray(), 0
for _ in range(height):
    kind, row = raw[i], bytearray(raw[i + 1:i + 1 + stride])
    i += 1 + stride
    if kind == 1:
        for x in range(bpp, stride):
            row[x] = (row[x] + row[x - bpp]) & 255
    elif kind == 2:
        row = bytearray((a + b) & 255 for a, b in zip(row, prev))
    elif kind == 3:
        for x in range(stride):
            left = row[x - bpp] if x >= bpp else 0
            row[x] = (row[x] + ((left + prev[x]) >> 1)) & 255
    elif kind == 4:
        for x in range(stride):
            a = row[x - bpp] if x >= bpp else 0
            b, c = prev[x], (prev[x - bpp] if x >= bpp else 0)
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            row[x] = (row[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
    out.append(0)
    for x in range(0, stride, bpp):
        alpha = row[x + 3] if bpp == 4 else 255
        out += bytes((row[x + k] * alpha + bg[k] * (255 - alpha) + 127) // 255 for k in range(3))
    prev = row

def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

with open(dest, "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\n")
    f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)))
    f.write(chunk(b"IDAT", zlib.compress(bytes(out), 9)))
    f.write(chunk(b"IEND", b""))
PY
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
  rsvg-convert -w 1024 -h 1024 -o "$TMP/ios-rgba.png" "$TMP/ios-backdrop.svg"
  flatten_png "$TMP/ios-rgba.png" "$TMP/AppIcon.png" "$tile"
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
