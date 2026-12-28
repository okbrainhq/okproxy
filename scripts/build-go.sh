#!/usr/bin/env bash
# Builds the release binaries and SHA256SUMS.
# Usage: scripts/build-go.sh [OUTPUT_DIR]      (default: dist)
set -euo pipefail
cd "$(dirname "$0")/.."

targets="linux/amd64 linux/arm64 darwin/arm64 darwin/amd64"
out=${1:-dist}
version=$(git describe --tags --always --dirty)

# Build aside, so that a failed build never leaves a mixed set behind.
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
for target in $targets; do
    echo "okproxy $version for $target"
    CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} \
        go build -trimpath -ldflags "-s -w -X main.version=$version" \
        -o "$tmp/okproxy-${target%/*}-${target#*/}" ./cmd/okproxy
done
(
    cd "$tmp"
    if command -v sha256sum >/dev/null; then sha256sum okproxy-*; else shasum -a 256 okproxy-*; fi >SHA256SUMS
)
mkdir -p "$out"
mv -f "$tmp"/okproxy-* "$tmp/SHA256SUMS" "$out/"
echo "Wrote $out"
