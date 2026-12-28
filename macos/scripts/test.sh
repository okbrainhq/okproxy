#!/usr/bin/env bash
set -euo pipefail

export PATH="$PATH:/opt/homebrew/bin:/usr/local/go/bin:/usr/local/bin"
export GOTOOLCHAIN=local

MACOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$MACOS_DIR/.build"
SWIFTPM_CACHE="$BUILD_DIR/swiftpm-cache"
CLANG_CACHE="$BUILD_DIR/clang-module-cache"

mkdir -p "$BUILD_DIR" "$SWIFTPM_CACHE" "$CLANG_CACHE"

# Isolate HOME in a temp directory so nothing in tests can read or write the
# owner's live ~/.okproxy, ~/.okproxy-dev, or Preferences.
TEST_HOME="$(mktemp -d)"
trap 'rm -rf "$TEST_HOME"' EXIT
export PYTHONDONTWRITEBYTECODE=1

section() {
  printf '\n==> %s\n' "$1"
}

section "Shell syntax checks"
while IFS= read -r script; do
  bash -n "$script"
done < <(find "$MACOS_DIR/scripts" -type f -name '*.sh' | sort)
python3 -B -c 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' \
  "$MACOS_DIR/scripts/fake_backend.py" "$TEST_HOME/fake_backend.pyc"

section "Swift unit tests (pipe protocol, child lifecycle, legacy import)"
export CLANG_MODULE_CACHE_PATH="$CLANG_CACHE"
SWIFTPM_TEST_FLAGS=(--product OkProxyMenuTests --cache-path "$SWIFTPM_CACHE")
test_log="$(mktemp)"
if ! (cd "$MACOS_DIR" && swift build "${SWIFTPM_TEST_FLAGS[@]}") >"$test_log" 2>&1; then
  if grep -q 'sandbox_apply: Operation not permitted' "$test_log"; then
    SWIFTPM_TEST_FLAGS+=(--disable-sandbox)
    (cd "$MACOS_DIR" && swift build "${SWIFTPM_TEST_FLAGS[@]}")
  else
    cat "$test_log" >&2
    rm -f "$test_log"
    exit 1
  fi
fi
rm -f "$test_log"

TEST_BIN_DIR="$(cd "$MACOS_DIR" && swift build "${SWIFTPM_TEST_FLAGS[@]}" --show-bin-path)"
HOME="$TEST_HOME" OKPROXY_FAKE_BACKEND="$MACOS_DIR/scripts/fake_backend.py" \
  "$TEST_BIN_DIR/OkProxyMenuTests"

verify_bundle() {
  local env="$1"
  local app_name="$2"
  local display_name="$3"
  local exec_name="$4"
  local bundle_id="$5"
  local icon_name="$6"
  local state_dir_name="$7"
  local app_port="$8"

  local bundle="$MACOS_DIR/dist/$app_name.app"
  local plist="$bundle/Contents/Info.plist"
  local shell_bin="$bundle/Contents/MacOS/$exec_name"
  local go_bin="$bundle/Contents/MacOS/okproxy"
  local icon="$bundle/Contents/Resources/$icon_name.icns"

  test -d "$bundle"
  test -x "$shell_bin"
  test -x "$go_bin"
  test -s "$icon"
  test -f "$plist"

  /usr/bin/plutil -lint "$plist" >/dev/null
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$plist")" = "$exec_name"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" = "$bundle_id"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleName' "$plist")" = "$display_name"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleDisplayName' "$plist")" = "$display_name"
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$plist")" = "$icon_name"
  test "$(/usr/libexec/PlistBuddy -c 'Print :AppEnvironment' "$plist")" = "$env"
  test "$(/usr/libexec/PlistBuddy -c 'Print :AppStateDirectoryName' "$plist")" = "$state_dir_name"
  test "$(/usr/libexec/PlistBuddy -c 'Print :AppPort' "$plist")" = "$app_port"
  test "$(/usr/libexec/PlistBuddy -c 'Print :AppImportLegacy' "$plist")" = "false"
  test "$(/usr/libexec/PlistBuddy -c 'Print :LSUIElement' "$plist")" = "true"

  # Ensure complete isolation from legacy OkProxy Client identifiers and state dirs.
  test "$exec_name" != "OkProxyClient"
  test "$bundle_id" != "hq.okbrain.okproxy.client"
  test "$bundle_id" != "hq.okbrain.okproxy.client.dev"
  test "$state_dir_name" != ".okproxy"
  test "$state_dir_name" != ".okproxy-dev"

  # Verify CGO_ENABLED=0 and version stamp on embedded Go binary.
  grep -q 'CGO_ENABLED=0' <<<"$(go version -m "$go_bin")"
  local ver_out
  ver_out="$("$go_bin" version)"
  [[ "$ver_out" == okproxy\ * ]]
  [[ "$ver_out" != "okproxy dev" ]]

  codesign --verify --deep --strict "$bundle"
  echo "Verified $bundle ($ver_out)"
}

section "Headless dev bundle build and verification"
"$MACOS_DIR/scripts/build.sh" --dev
verify_bundle "dev" "OkProxy Go-Dev" "OkProxy Go Dev" "OkProxyGo-Dev" "hq.okbrain.okproxy.go.dev" "OkProxyGoDev" ".okproxy-go-dev" "4782"

section "Headless prod bundle build and verification"
"$MACOS_DIR/scripts/build.sh" --prod
verify_bundle "prod" "OkProxy Go" "OkProxy Go" "OkProxyGo" "hq.okbrain.okproxy.go" "OkProxyGo" ".okproxy-go" "4781"

printf '\nAll macos checks passed.\n'
