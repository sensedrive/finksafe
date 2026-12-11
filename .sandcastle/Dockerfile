# Projekt-Image auf dem Basis-Image des Pakets lul-workr (git, gh, jq, Docker-CLI,
# Claude Code, Cursor, omp). Debian-Pakete stehen in .lul-workr.json unter
# engine.sandcastle.image.extras.
#
# Dazu kommt die Swift-Toolchain für Linux: Damit bauen und testen die Agenten die
# plattformneutralen Teile (FinksafeCore, FinksafeSync, Broker, CLI, Plugin-Tests).
# Die macOS-App und die iPhone-App brauchen Xcode; die prüft die CI auf macos-latest.
ARG LUL_WORKR_VERSION
FROM lul-workr-sandbox:${LUL_WORKR_VERSION}-node24

ARG SWIFT_VERSION=6.1
USER root
RUN set -eux; \
  case "$(dpkg --print-architecture)" in \
    arm64) PLATFORM=debian12-aarch64 ;; \
    amd64) PLATFORM=debian12 ;; \
    *) echo "keine Swift-Toolchain für diese Architektur" >&2; exit 1 ;; \
  esac; \
  DIR="$PLATFORM"; \
  curl -fsSL "https://download.swift.org/swift-${SWIFT_VERSION}-release/${DIR}/swift-${SWIFT_VERSION}-RELEASE/swift-${SWIFT_VERSION}-RELEASE-${PLATFORM}.tar.gz" \
    | tar -xz -C /opt; \
  mv "/opt/swift-${SWIFT_VERSION}-RELEASE-${PLATFORM}" /opt/swift
ENV PATH="/opt/swift/usr/bin:$PATH"
USER agent
RUN swift --version
