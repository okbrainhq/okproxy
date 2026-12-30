#!/bin/sh
# Runs the matching release binary from dist/ for this host's OS and architecture.
# Build release binaries first with: scripts/build-go.sh
set -eu

script_path=$0
case "$script_path" in
    */*) ;;
    *)
        resolved=$(command -v -- "$script_path" 2>/dev/null || true)
        if [ -n "$resolved" ]; then
            script_path=$resolved
        fi
        ;;
esac

script_dir=$(CDPATH='' cd -P -- "$(dirname -- "$script_path")" && pwd -P)

raw_os=$(uname -s)
case "$raw_os" in
    Linux)  os=linux ;;
    Darwin) os=darwin ;;
    *)
        printf 'okproxy.sh: unsupported operating system: %s (supported: Linux, Darwin)\n' "$raw_os" >&2
        exit 1
        ;;
esac

raw_arch=$(uname -m)
case "$raw_arch" in
    x86_64 | amd64)  arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *)
        printf 'okproxy.sh: unsupported architecture: %s (supported: amd64/x86_64, arm64/aarch64)\n' "$raw_arch" >&2
        exit 1
        ;;
esac

bin="$script_dir/dist/okproxy-$os-$arch"

if [ ! -e "$bin" ]; then
    printf 'okproxy.sh: release binary not found: %s\n' "$bin" >&2
    printf 'Build release binaries first with: scripts/build-go.sh\n' >&2
    exit 1
fi

if [ -d "$bin" ]; then
    printf 'okproxy.sh: expected an executable binary, found directory: %s\n' "$bin" >&2
    printf 'Rebuild release binaries with: scripts/build-go.sh\n' >&2
    exit 1
fi

if [ ! -x "$bin" ]; then
    printf 'okproxy.sh: release binary is not executable: %s\n' "$bin" >&2
    printf 'Run chmod +x "%s" or rebuild with: scripts/build-go.sh\n' "$bin" >&2
    exit 1
fi

exec "$bin" "$@"
