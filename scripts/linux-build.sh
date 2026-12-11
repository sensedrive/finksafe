#!/usr/bin/env bash
# Linux build and tests in Docker (ADR 0005): release binaries (Swift stdlib linked statically, needs only libcurl on
# the target) to build/linux/<arch>/, then `swift test` and the plugin tests.
#   scripts/linux-build.sh [--no-test]
# FINKSAFE_SWIFT_IMAGE overrides the toolchain image (default swift:6.1-jammy).
set -euo pipefail
cd "$(dirname "$0")/.."

image="${FINKSAFE_SWIFT_IMAGE:-swift:6.1-jammy}"
tests=1
for arg in "$@"; do
  case "$arg" in
    --no-test) tests=0 ;;
    *) echo "unbekannte Option: $arg" >&2; exit 64 ;;
  esac
done

arch="$(docker run --rm "$image" uname -m)"
out="build/linux/$arch"
mkdir -p "$out"
# Build products live in a Docker volume, not in the checkout (which is mounted read-only).
volume="finksafe-linux-${arch}-$(echo "$image" | tr -c 'a-zA-Z0-9.\n' '-')"

docker run --rm -e TESTS="$tests" -v "$PWD":/src:ro -v "$volume":/scratch -v "$PWD/$out":/out -w /src "$image" bash -euo pipefail -c '
  flags="-c release --static-swift-stdlib --scratch-path /scratch/release"
  swift build $flags
  bin="$(swift build $flags --show-bin-path)"
  install -m 0755 "$bin/finksafe-broker" "$bin/finksafe-cli" "$bin/finksafe-plugin-test" /out/
  strip /out/finksafe-broker /out/finksafe-cli /out/finksafe-plugin-test
  echo "Binaries: $(ls /out | tr "\n" " ")"
  if [ "$TESTS" = 1 ]; then
    swift test --scratch-path /scratch/debug
    /out/finksafe-plugin-test plugins
  fi
'
echo "✓ Linux ($arch): $out"
