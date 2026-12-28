# shellcheck shell=bash
# Shared by the *-go.sh deployment scripts. The first half runs on your
# machine (keep it working with bash 3.2 of macOS), the second on the target.

say() { printf '%s\n' "$*"; }
die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

# run executes a command that changes something. A dry run only prints it.
run() {
    if [ -n "${DRY_RUN:-}" ]; then
        printf '  would run:'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

# put PATH MODE replaces a file with stdin in one step.
put() {
    if [ -n "${DRY_RUN:-}" ]; then
        printf '  would write %s\n' "$1"
        sed 's/^/    | /'
        return
    fi
    mkdir -p "$(dirname "$1")"
    (umask 077 && cat >"$1.tmp")
    chmod "$2" "$1.tmp"
    mv -f "$1.tmp" "$1"
}

# at_exit COMMAND cleans up however the script ends. Signals get a trap of their
# own: with only an EXIT trap, bash sometimes hangs at full load when the loss of
# the SSH connection ends it.
at_exit() {
    # shellcheck disable=SC2064 # COMMAND comes with its quotes
    trap "$1" EXIT
    trap 'exit 129' HUP INT PIPE TERM
}

checksums() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# ---------------------------------------------------------------- your machine

# stage SOURCE NAME adds a file to the upload.
stage() {
    [ -f "$1" ] || die "file not found: $1"
    cp "$1" "$STAGE/$2"
}

# stage_binary MACHINE adds the release for `uname -m` of the target.
stage_binary() {
    local name
    case "$1" in
        x86_64 | amd64) name=okproxy-linux-amd64 ;;
        aarch64 | arm64) name=okproxy-linux-arm64 ;;
        *) die "there is no release for the processor type '$1'" ;;
    esac
    [ -f "$DIST/$name" ] && [ -f "$DIST/SHA256SUMS" ] || die "$DIST/$name is missing: run scripts/build-go.sh"
    [ "$(cd "$DIST" && checksums "$name")" = "$(grep " $name\$" "$DIST/SHA256SUMS")" ] ||
        die "$DIST/$name does not match SHA256SUMS: run scripts/build-go.sh again"
    stage "$DIST/$name" okproxy
}

# stage_settings NAME... passes settings on in a file. No value ever becomes
# part of a remote command line.
stage_settings() {
    local name
    for name in "$@"; do
        printf '%s=%q\n' "$name" "${!name:-}"
    done >"$STAGE/settings"
}

check_host() {
    case "$HOST" in
        '') die "no host: give user@host, or set DEPLOY_HOST in $CONFIG" ;;
        -* | *[!A-Za-z0-9@._:%-]*) die "bad host: $HOST" ;;
    esac
    case "$SSH_PORT" in
        *[!0-9]*) die "SSH_PORT must be a number" ;;
    esac
}

# on_target COMMAND runs a constant command, without single quotes in it, in
# the home directory of the target.
on_target() {
    local tty=-T
    if [ -n "$LOCAL" ]; then
        (cd ~ && sh -c "$1")
        return
    fi
    # A terminal lets sudo ask for a password.
    if [ -t 0 ] && [ -t 1 ]; then tty=-t; fi
    ssh "$tty" ${SSH_PORT:+-p "$SSH_PORT"} "$HOST" "sh -c '$1'"
}

# run_target SCRIPT ACTION [root] uploads the staged files and starts SCRIPT.
run_target() {
    local sudo='' status=0
    # shellcheck disable=SC2016 # the target expands it
    if [ -n "${3:-}" ]; then sudo='$([ "$(id -u)" = 0 ] || echo sudo) '; fi
    (cd "$STAGE" && checksums ./* >MANIFEST.tmp && mv MANIFEST.tmp MANIFEST)
    on_target "umask 077 && rm -rf .okproxy-upload && mkdir .okproxy-upload"
    if [ -n "$LOCAL" ]; then
        cp "$STAGE"/* ~/.okproxy-upload/
    else
        scp -q ${SSH_PORT:+-P "$SSH_PORT"} "$STAGE"/* "$HOST:.okproxy-upload/"
    fi
    on_target "cd .okproxy-upload && ${sudo}bash ./$1 $2" || status=$?
    if [ "$status" = 255 ] && [ -z "$LOCAL" ]; then
        say "The SSH connection was lost. If the action had started, it finishes or undoes"
        say "itself on the target. Look at the result with the action: status"
    fi
    return "$status"
}

# ------------------------------------------------------------------ the target
#
# A change has three steps:
#   try    prepares everything, then stops the old units and starts the new ones
#          with a unit file in /run. The permanent files stay as they are, so
#          even a reboot in the middle returns to the old state.
#   gate   proves that the new state works.
#   keep   makes it permanent.
# The action runs as its own systemd unit. However it ends, systemd then runs
# `recover`, which starts the old units again unless keep was reached.
#
# The including script sets SELF (its file name), BASE (releases and log), UNIT,
# DEPLOY_UNIT, UNIT_DIR (permanent unit files), TRIAL_DIR (unit files in /run),
# PENDING (a file in /run), IDENTITY, NEW_IDENTITY and SCRATCH (a directory that
# recover removes), and defines ctl, render_unit and one do_ACTION for each action.

# quote_words prints its arguments as words of an ExecStart line.
quote_words() {
    local word out=''
    for word in "$@"; do
        word=${word//\\/\\\\}
        word=${word//\"/\\\"}
        word=${word//%/%%}
        word=${word//'$'/'$$'}
        out="$out \"$word\""
    done
    printf '%s' "${out# }"
}

# clean_values refuses control characters: a line break in a setting would
# start a new directive in the unit file.
clean_values() {
    local name
    for name in "$@"; do
        case "${!name:-}" in
            *[[:cntrl:]]*) die "$name contains a control character" ;;
        esac
    done
}

contains() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }
is_active() { ctl is-active --quiet "$1" 2>/dev/null; }
has_unit() { ctl cat "$1" >/dev/null 2>&1; }
current_release() { readlink "$BASE/current" 2>/dev/null || true; }

deploy_running() {
    case "$(ctl is-active "$DEPLOY_UNIT" 2>/dev/null)" in
        active | activating | deactivating) return 0 ;;
    esac
    return 1
}

# drop_secrets removes what an action may have left behind.
drop_secrets() {
    rm -rf "${BASE:?}/deploy/okproxy" "${BASE:?}/deploy/new.okproxy" "${IDENTITY:?}.new" "${SCRATCH:?}"
}

# take_upload copies the upload to BASE/deploy. The deployment then does not
# depend on a home directory, and the scripts stay there for use without SSH.
take_upload() {
    [ "$PWD" != "$BASE/deploy" ] || return 0
    case "$PWD" in
        */.okproxy-upload) ;;
        *) die "start this with ${SELF/-remote/} on your machine" ;;
    esac
    mkdir -p "$BASE"
    rm -rf "${BASE:?}/deploy"
    (umask 077 && mkdir "$BASE/deploy" && cp ./* "$BASE/deploy/")
    rm -rf "${PWD:?}"
    cd "$BASE/deploy"
    checksums -c MANIFEST >/dev/null || { drop_secrets && die "the upload is damaged; nothing was changed"; }
}

# detach ACTION runs the action as its own unit, which the loss of this session
# cannot touch, and shows its log.
detach() {
    local bash running=1 lines=0 text
    if deploy_running; then die "another deployment is running: see the action status"; fi
    take_upload
    bash=$(command -v bash)
    if [ -f "$BASE/deploy.log" ]; then mv -f "$BASE/deploy.log" "$BASE/deploy.log.1"; fi
    put "$BASE/deploy.log" 600 </dev/null
    put "$TRIAL_DIR/$DEPLOY_UNIT.service" 644 <<EOF
[Unit]
Description=okproxy deployment: $1

[Service]
ExecStart=$(quote_words "$bash" "$BASE/deploy/$SELF" run "$1")
ExecStopPost=$(quote_words "$bash" "$BASE/deploy/$SELF" recover)
RuntimeMaxSec=900
TimeoutStopSec=300
EOF
    ctl daemon-reload
    ctl reset-failed "$DEPLOY_UNIT" 2>/dev/null || true
    ctl start "$DEPLOY_UNIT" || { drop_secrets && die "the deployment did not start; nothing was changed"; }
    while [ -n "$running" ]; do
        # Ask before reading, so that the last lines are never missed.
        if deploy_running; then sleep 1; else running=''; fi
        text=$(tail -n "+$((lines + 1))" "$BASE/deploy.log")
        if [ -n "$text" ]; then
            printf '%s\n' "$text"
            lines=$((lines + $(printf '%s\n' "$text" | wc -l)))
        fi
    done
    [ "$(tail -n 1 "$BASE/deploy.log")" = "RESULT: ok" ]
}

# add_release stores the uploaded binary and sets RELEASE to its directory.
add_release() {
    local version id
    [ -f ./okproxy ] || die "no binary was uploaded: use install or update on your machine"
    chmod 755 ./okproxy
    version=$(./okproxy version) || die "the binary does not run on this machine"
    id=$(printf '%s' "${version#okproxy }" | tr -c 'A-Za-z0-9._-' _)-$(checksums okproxy | cut -c1-8)
    RELEASE=$BASE/releases/$id
    say "Release $id"
    if [ ! -x "$RELEASE/bin/okproxy" ]; then
        run mkdir -p "$RELEASE/bin"
        run cp okproxy "$RELEASE/bin/okproxy.tmp"
        run mv -f "$RELEASE/bin/okproxy.tmp" "$RELEASE/bin/okproxy"
        # Without its label, SELinux does not let systemd start it.
        if command -v restorecon >/dev/null; then run restorecon -R "$BASE/releases"; fi
    fi
}

# okp runs the uploaded binary, or without one the release in use.
okp() { if [ -x ./okproxy ]; then ./okproxy "$@"; else "$RELEASE/bin/okproxy" "$@"; fi; }

# use_previous_release sets RELEASE for `update --previous`.
use_previous_release() {
    RELEASE=$(readlink "$BASE/previous") || die "there is no previous release"
    [ -x "$RELEASE/bin/okproxy" ] || die "the previous release is gone: $RELEASE"
    say "Previous release ${RELEASE##*/}"
}

stop_unit() { run ctl stop "$1" || die "$1 did not stop"; }
start_unit() { run ctl start "$1" || die "$1 did not start"; }

# try STAGE "OLD UNITS" "NEW UNITS" needs RELEASE. List the most important unit
# first: it stops last and starts first.
try() {
    local unit reversed=''
    OLD=$2 NEW=$3
    render_unit "$1" "$BASE/current/bin/okproxy" "$IDENTITY" | put "$UNIT_DIR/$UNIT.service.new" 644
    run ln -sfn "$RELEASE" "$BASE/current.new"
    printf 'OLD=%q\nNEW=%q\n' "$OLD" "$NEW" | put "$PENDING" 600
    if contains "$NEW" "$UNIT"; then
        render_unit "$1" "$RELEASE/bin/okproxy" "${NEW_IDENTITY:-$IDENTITY}" | put "$TRIAL_DIR/$UNIT.service" 644
    fi
    run ctl daemon-reload
    say "Switching from [$OLD] to [$NEW]"
    for unit in $OLD; do reversed="$unit $reversed"; done
    for unit in $reversed; do stop_unit "$unit"; done
    for unit in $NEW; do start_unit "$unit"; done
}

# keep [UNIT] makes the trial permanent. UNIT is not enabled at boot.
keep() {
    local unit dir old
    old=$(current_release)
    if [ -n "$NEW_IDENTITY" ]; then run mv -f "$NEW_IDENTITY" "$IDENTITY"; fi
    run mv -fT "$BASE/current.new" "$BASE/current"
    run mv -f "$UNIT_DIR/$UNIT.service.new" "$UNIT_DIR/$UNIT.service"
    run rm -f "${PENDING:?}" "${TRIAL_DIR:?}/${UNIT:?}.service"
    run ctl daemon-reload
    # Enable first: a machine that stops in between must not come up with nothing.
    for unit in $NEW; do
        [ "$unit" = "${1:-}" ] || run ctl enable "$unit" ||
            die "the new state runs, but $unit is not enabled: it would not start after a reboot"
    done
    for unit in $OLD; do
        contains "$NEW" "$unit" || run ctl disable "$unit" ||
            die "the new state runs, but $unit is still enabled: disable it by hand"
    done
    if [ -n "$old" ] && [ "$old" != "$RELEASE" ]; then run ln -sfn "$old" "$BASE/previous"; fi
    old=$(readlink "$BASE/previous" || true)
    for dir in "$BASE"/releases/*; do
        [ ! -d "$dir" ] || [ "$dir" = "$RELEASE" ] || [ "$dir" = "$old" ] || run rm -rf "${dir:?}"
    done
}

# recover ends every deployment.
recover() {
    local unit failed=''
    exec >>"$BASE/deploy.log" 2>&1
    if [ -f "$PENDING" ]; then
        # shellcheck source=/dev/null
        . "$PENDING"
        say "Returning to [$OLD]"
        rm -f "${TRIAL_DIR:?}/${UNIT:?}.service" "${UNIT_DIR:?}/${UNIT:?}.service.new" "${BASE:?}/current.new"
        ctl daemon-reload || say "Warning: daemon-reload failed"
        # Stop first: the old units need the ports.
        for unit in $NEW; do ctl stop "$unit" || say "Warning: $unit did not stop"; done
        for unit in $OLD; do
            ctl start "$unit" || { sleep 2 && ctl start "$unit"; } || failed="$failed $unit"
        done
        if [ -z "$failed" ]; then
            rm -f "${PENDING:?}"
            say "The old state is back."
        else
            say "MANUAL ACTION NEEDED: these units do not start:$failed"
        fi
    fi
    drop_secrets
    [ "$(tail -n 1 "$BASE/deploy.log")" = "RESULT: ok" ] || say "RESULT: failed"
}

last_deployment() {
    if deploy_running; then say "A deployment is running now:"; else say "Last deployment:"; fi
    if [ -f "$BASE/deploy.log" ]; then tail -n 15 "$BASE/deploy.log" | sed 's/^/  /'; else say "  none"; fi
}

# target_main ACTION is the entry point on the target.
target_main() {
    umask 022
    case "$1" in
        run)
            exec >>"$BASE/deploy.log" 2>&1
            say "$2, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
            "do_${2//-/_}"
            say "RESULT: ok"
            ;;
        recover) recover ;;
        status) do_status ;;
        *)
            # Whatever happens, no private key stays in the home directory.
            UPLOAD=$PWD
            [ "$UPLOAD" = "$BASE/deploy" ] ||
                at_exit 'rm -f "${UPLOAD:?}/okproxy" "${UPLOAD:?}/new.okproxy"'
            if [ -z "${DRY_RUN:-}" ]; then
                detach "$1"
            else
                say "Dry run: the checks are real, but nothing is changed."
                "do_${1//-/_}"
            fi
            ;;
    esac
}
