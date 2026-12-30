#!/bin/sh
# Self-contained POSIX test suite for root ./okproxy.sh.
# Uses temporary copies, a fake uname, and stub binaries; touches no repo or user state.
set -eu

repo_root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." && pwd -P)
src_script="$repo_root/okproxy.sh"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT

pass_count=0

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

pass() {
    pass_count=$((pass_count + 1))
    printf 'PASS: %s\n' "$1"
}

assert_eq() {
    got=$1
    want=$2
    msg=$3
    if [ "$got" != "$want" ]; then
        printf 'FAIL: %s\n  got:  %s\n  want: %s\n' "$msg" "$got" "$want" >&2
        exit 1
    fi
}

assert_contains() {
    haystack=$1
    needle=$2
    msg=$3
    case "$haystack" in
        *"$needle"*) ;;
        *)
            printf 'FAIL: %s\n  expected substring: %s\n  actual output:\n%s\n' "$msg" "$needle" "$haystack" >&2
            exit 1
            ;;
    esac
}

# 1. Syntax & executable check on the real script.
[ -x "$src_script" ] || fail "okproxy.sh must be executable"
sh -n "$src_script" || fail "sh -n okproxy.sh failed"
pass "okproxy.sh is executable and passes sh -n"

# Prepare temp repo copy with spaces in its path + fake uname + caller cwd with spaces.
repo_copy="$tmp/repo with spaces"
caller_cwd="$tmp/caller cwd"
fake_bin="$tmp/fake bin"
mkdir -p "$repo_copy/dist" "$caller_cwd" "$fake_bin"
cp "$src_script" "$repo_copy/okproxy.sh"
chmod 0755 "$repo_copy/okproxy.sh"

# Create files in caller_cwd that would match globs if unquoted.
: >"$caller_cwd/a.okproxy"
: >"$caller_cwd/b.okproxy"

cat >"$fake_bin/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -s) printf '%s\n' "${FAKE_UNAME_S:?}" ;;
    -m) printf '%s\n' "${FAKE_UNAME_M:?}" ;;
    *)  printf 'unexpected uname args: %s\n' "$*" >&2; exit 2 ;;
esac
EOF
chmod 0755 "$fake_bin/uname"

make_stub() {
    target=$1
    stub_path="$repo_copy/dist/okproxy-$target"
    cat >"$stub_path" <<EOF
#!/bin/sh
printf 'TARGET=%s\n' '$target'
printf 'CWD=%s\n' "\$(pwd -P)"
printf 'ARGC=%s\n' "\$#"
i=1
for arg in "\$@"; do
    printf 'ARG%d=[%s]\n' "\$i" "\$arg"
    i=\$((i + 1))
done
if [ -n "\${STUB_EXIT:-}" ]; then
    exit "\$STUB_EXIT"
fi
EOF
    chmod 0755 "$stub_path"
}

for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
    make_stub "$target"
done

run_with_fake_uname() {
    os_val=$1
    arch_val=$2
    shift 2
    PATH="$fake_bin:$PATH" FAKE_UNAME_S="$os_val" FAKE_UNAME_M="$arch_val" "$@"
}

# 2. All supported OS/arch combinations.
check_platform() {
    os_val=$1
    arch_val=$2
    want_target=$3
    out=$(cd "$caller_cwd" && run_with_fake_uname "$os_val" "$arch_val" "$repo_copy/okproxy.sh" version)
    assert_contains "$out" "TARGET=$want_target" "platform $os_val/$arch_val selects $want_target"
    assert_contains "$out" "CWD=$(CDPATH='' cd -P -- "$caller_cwd" && pwd -P)" "platform $os_val/$arch_val preserves cwd"
    assert_contains "$out" "ARGC=1" "platform $os_val/$arch_val argc"
    assert_contains "$out" "ARG1=[version]" "platform $os_val/$arch_val arg"
    pass "platform $os_val/$arch_val -> okproxy-$want_target"
}

check_platform Linux x86_64 linux-amd64
check_platform Linux amd64 linux-amd64
check_platform Linux aarch64 linux-arm64
check_platform Linux arm64 linux-arm64
check_platform Darwin x86_64 darwin-amd64
check_platform Darwin amd64 darwin-amd64
check_platform Darwin arm64 darwin-arm64
check_platform Darwin aarch64 darwin-arm64

# 3. Relative path invocation from another cwd with spaces.
out=$(cd "$caller_cwd" && run_with_fake_uname Linux x86_64 "../repo with spaces/okproxy.sh" status)
assert_contains "$out" "TARGET=linux-amd64" "relative path invocation target"
assert_contains "$out" "CWD=$(CDPATH='' cd -P -- "$caller_cwd" && pwd -P)" "relative path invocation cwd"
assert_contains "$out" "ARG1=[status]" "relative path invocation arg"
pass "relative path invocation from another cwd with spaces"

# 4. Zero args and tricky args (spaces, globs, empty string, dashes, quotes).
out=$(cd "$caller_cwd" && run_with_fake_uname Linux x86_64 "$repo_copy/okproxy.sh")
assert_contains "$out" "ARGC=0" "zero args forwarded"
pass "zero args forwarded unchanged"

out=$(cd "$caller_cwd" && run_with_fake_uname Linux x86_64 "$repo_copy/okproxy.sh" \
    "hello world" "*.okproxy" "*" "" "--" "-n" "a'b\"c")
assert_contains "$out" "ARGC=7" "tricky args count"
assert_contains "$out" "ARG1=[hello world]" "arg with space"
assert_contains "$out" "ARG2=[*.okproxy]" "arg with glob not expanded"
assert_contains "$out" "ARG3=[*]" "star glob not expanded"
assert_contains "$out" "ARG4=[]" "empty arg preserved"
assert_contains "$out" "ARG5=[--]" "double dash preserved"
assert_contains "$out" "ARG6=[-n]" "flag preserved"
assert_contains "$out" "ARG7=[a'b\"c]" "quotes preserved"
pass "tricky args (spaces, globs, empty, flags, quotes) forwarded unchanged"

# 5. Exit status preservation.
set +e
(cd "$caller_cwd" && STUB_EXIT=42 run_with_fake_uname Linux x86_64 "$repo_copy/okproxy.sh" version >/dev/null)
status=$?
set -e
assert_eq "$status" "42" "exit status forwarded unchanged"
pass "exit status 42 forwarded unchanged"

# 6. exec PID and signal forwarding (SIGTERM hits the stub directly).
sig_pid_file="$tmp/sig.pid"
sig_caught_file="$tmp/sig.caught"
cat >"$repo_copy/dist/okproxy-linux-amd64" <<EOF
#!/bin/sh
trap 'printf caught >"$sig_caught_file"; exit 143' TERM
printf '%s\n' "\$$" >"$sig_pid_file"
while :; do
    sleep 1
done
EOF
chmod 0755 "$repo_copy/dist/okproxy-linux-amd64"

(cd "$caller_cwd" && PATH="$fake_bin:$PATH" FAKE_UNAME_S=Linux FAKE_UNAME_M=x86_64 exec "$repo_copy/okproxy.sh") &
launcher_pid=$!

tries=0
while [ ! -s "$sig_pid_file" ] && [ "$tries" -lt 50 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    tries=$((tries + 1))
done
[ -s "$sig_pid_file" ] || fail "signal stub did not start"
stub_pid=$(cat "$sig_pid_file")
assert_eq "$stub_pid" "$launcher_pid" "exec replaces shell process (same PID)"

kill -TERM "$launcher_pid"
set +e
wait "$launcher_pid"
sig_status=$?
set -e
assert_eq "$sig_status" "143" "SIGTERM exit status forwarded"
assert_eq "$(cat "$sig_caught_file" 2>/dev/null || true)" "caught" "SIGTERM delivered directly to stub"
pass "exec replaces shell PID and forwards SIGTERM directly"

# 7. Error cases (no silent downloads or overwrites).
expect_error() {
    os_val=$1
    arch_val=$2
    needle1=$3
    needle2=$4
    label=$5
    err_file="$tmp/err.txt"
    set +e
    (cd "$caller_cwd" && run_with_fake_uname "$os_val" "$arch_val" "$repo_copy/okproxy.sh" version >/dev/null 2>"$err_file")
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
        fail "$label: expected non-zero exit"
    fi
    err_text=$(cat "$err_file")
    assert_contains "$err_text" "$needle1" "$label (message)"
    if [ -n "$needle2" ]; then
        assert_contains "$err_text" "$needle2" "$label (hint)"
    fi
    pass "$label"
}

expect_error FreeBSD x86_64 "unsupported operating system: FreeBSD" "" "unsupported OS error"
expect_error Linux armv7l "unsupported architecture: armv7l" "" "unsupported arch error"

# Missing binary.
rm -f "$repo_copy/dist/okproxy-linux-amd64"
expect_error Linux x86_64 "release binary not found" "scripts/build-go.sh" "missing binary error"
[ ! -e "$repo_copy/dist/okproxy-linux-amd64" ] || fail "missing binary error must not create files"

# Non-executable binary.
printf '#!/bin/sh\nexit 0\n' >"$repo_copy/dist/okproxy-linux-amd64"
chmod 0644 "$repo_copy/dist/okproxy-linux-amd64"
expect_error Linux x86_64 "release binary is not executable" "scripts/build-go.sh" "non-executable binary error"

# Directory in place of binary.
rm -f "$repo_copy/dist/okproxy-linux-amd64"
mkdir -p "$repo_copy/dist/okproxy-linux-amd64"
expect_error Linux x86_64 "found directory" "scripts/build-go.sh" "directory instead of binary error"

printf 'All %d okproxy.sh tests passed.\n' "$pass_count"
