#!/usr/bin/env bash
set -euo pipefail

export PATH="$PATH:/opt/homebrew/bin:/usr/local/go/bin:/usr/local/bin"
export GOTOOLCHAIN=local

MACOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$MACOS_DIR/.." && pwd)"
DIST_DIR="$MACOS_DIR/dist"
BUILD_DIR="$MACOS_DIR/.build"
SWIFTPM_CACHE="$BUILD_DIR/swiftpm-cache"
CLANG_CACHE="$BUILD_DIR/clang-module-cache"

ENV="dev"
for arg in "$@"; do
  case "$arg" in
    --prod) ENV="prod" ;;
    --dev)  ENV="dev" ;;
    *)
      echo "usage: $0 [--dev|--prod]" >&2
      exit 2
      ;;
  esac
done

if [[ "$ENV" == "prod" ]]; then
  APP_NAME="OkProxy Client"
  EXECUTABLE_NAME="OkProxyClient"
  BUNDLE_ID="hq.okbrain.okproxy.client"
  ICON_NAME="OkProxyClient"
  PLIST="$MACOS_DIR/Info.plist"
else
  APP_NAME="OkProxy Client-Dev"
  EXECUTABLE_NAME="OkProxyClient-Dev"
  BUNDLE_ID="hq.okbrain.okproxy.client.dev"
  ICON_NAME="OkProxyClientDev"
  PLIST="$MACOS_DIR/Info-Dev.plist"
fi

APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
APP_CONTENTS="$APP_BUNDLE/Contents"
APP_MACOS="$APP_CONTENTS/MacOS"
APP_RESOURCES="$APP_CONTENTS/Resources"
APP_BINARY="$APP_MACOS/$EXECUTABLE_NAME"
GO_BINARY="$APP_MACOS/okproxy"
INFO_PLIST="$APP_CONTENTS/Info.plist"
ICON_FILE="$BUILD_DIR/icons/$ICON_NAME.icns"

mkdir -p "$BUILD_DIR" "$SWIFTPM_CACHE" "$CLANG_CACHE" "$BUILD_DIR/icons" "$DIST_DIR"

# Serialize concurrent builds so two runs cannot corrupt .build or dist/.
# shellcheck source=lib/build-lock.sh
source "$MACOS_DIR/scripts/lib/build-lock.sh"
okproxy_acquire_build_lock "$BUILD_DIR/.okproxy-build.lock" 300 || exit 1
trap 'okproxy_release_build_lock' EXIT
trap 'okproxy_release_build_lock; exit 130' INT
trap 'okproxy_release_build_lock; exit 143' TERM

# Compute version stamp for the Go binary.
VERSION="${OKPROXY_VERSION:-}"
if [[ -z "$VERSION" ]]; then
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    VERSION="$(git -C "$REPO_ROOT" describe --tags --always --dirty 2>/dev/null || git -C "$REPO_ROOT" rev-parse --short HEAD)"
  else
    VERSION="dev"
  fi
fi

export CLANG_MODULE_CACHE_PATH="$CLANG_CACHE"
export CODE_SIGNING_ALLOWED=NO
export CODE_SIGN_IDENTITY="-"

# Build the Swift shell. Fall back to --disable-sandbox if nested inside an
# agent or CI sandbox where SwiftPM's own seatbelt cannot nest.
SWIFTPM_FLAGS=(-c release --product OkProxyClient --cache-path "$SWIFTPM_CACHE")
build_log="$(mktemp)"
trap 'rm -f "$build_log"; okproxy_release_build_lock' EXIT
if ! (cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}") >"$build_log" 2>&1; then
  if grep -q 'sandbox_apply: Operation not permitted' "$build_log"; then
    SWIFTPM_FLAGS+=(--disable-sandbox)
    (cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}")
  else
    cat "$build_log" >&2
    exit 1
  fi
fi
rm -f "$build_log"

SWIFT_BIN_DIR="$(cd "$MACOS_DIR" && swift build "${SWIFTPM_FLAGS[@]}" --show-bin-path)"
SWIFT_BINARY="$SWIFT_BIN_DIR/OkProxyClient"

# Build the Go binary with CGO disabled and version stamped.
STAGED_GO="$BUILD_DIR/okproxy-$ENV"
(
  cd "$REPO_ROOT"
  GOTOOLCHAIN=local CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" \
    -o "$STAGED_GO" \
    ./cmd/okproxy
)

# Generate the .icns icon (CoreGraphics + ImageIO, safe in headless shells).
/usr/bin/swift -module-cache-path "$CLANG_CACHE" \
  "$MACOS_DIR/scripts/generate_app_icon.swift" "$ICON_FILE" "$ENV"

# Assemble bundle in macos/dist/ without installing anywhere.
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_MACOS" "$APP_RESOURCES"
cp "$SWIFT_BINARY" "$APP_BINARY"
cp "$STAGED_GO" "$GO_BINARY"
chmod 0755 "$APP_BINARY" "$GO_BINARY"
cp "$PLIST" "$INFO_PLIST"
cp "$ICON_FILE" "$APP_RESOURCES/$ICON_NAME.icns"

/usr/libexec/PlistBuddy -c "Set :CFBundleExecutable $EXECUTABLE_NAME" "$INFO_PLIST" >/dev/null
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$INFO_PLIST" >/dev/null
/usr/libexec/PlistBuddy -c "Set :CFBundleIconFile $ICON_NAME" "$INFO_PLIST" >/dev/null
/usr/bin/plutil -lint "$INFO_PLIST" >/dev/null

# Ad-hoc sign the embedded Go binary first, then the outer bundle.
codesign --force --sign - --timestamp=none "$GO_BINARY"
codesign --force --sign - --timestamp=none "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "Built $APP_BUNDLE (env=$ENV, version=$VERSION)"
