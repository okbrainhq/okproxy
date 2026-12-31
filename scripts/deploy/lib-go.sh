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

# expand_tilde expands a leading ~ or ~/ even when quoted in a config file.
expand_tilde() {
    case "$1" in
        '~') printf '%s' "$HOME" ;;
        '~/'*) printf '%s' "$HOME/${1#"~/"}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# resolve_config PATH CALLER_PWD expands ~ and falls back to CALLER_PWD for
# relative paths when the script was invoked outside the repository root.
resolve_config() {
    local cfg
    cfg=$(expand_tilde "$1")
    case "$cfg" in
        /*) ;;
        *)
            if [ ! -f "$cfg" ] && [ -n "${2:-}" ] && [ -f "$2/$cfg" ]; then
                cfg=$2/$cfg
            fi
            ;;
    esac
    printf '%s' "$cfg"
}

# load_config PATH sources a config file without letting bash search $PATH.
load_config() {
    case "$1" in
        */*)
            # shellcheck source=/dev/null
            . "$1"
            ;;
        *)
            # shellcheck source=/dev/null
            . "./$1"
            ;;
    esac
}

# ---------------------------------------------------------------- your machine

# no_credentials NAME VALUE refuses a website setting with user information,
# which would end up in process lists and logs. The message must not contain
# VALUE. An @ is refused everywhere: in a password with a / or # that is not
# escaped, it does not end up in the user information.
no_credentials() {
    case "$2" in
        *@*) die "$1 contains credentials, or another @ (write that as %40). Remove the credentials and use a public page, or accept a status such as 401 for it. Nothing was changed" ;;
    esac
}

# check_url NAME URL refuses what is not a plain http or https URL. The message
# must not contain URL.
check_url() {
    local host port=''
    no_credentials "$1" "$2"
    case "$2" in
        [Hh][Tt][Tt][Pp]://* | [Hh][Tt][Tt][Pp][Ss]://*) ;;
        *) die "$1 must start with http:// or https://. Nothing was changed" ;;
    esac
    host=${2#*://}
    host=${host%%[/?#]*}
    case "$host" in
        \[*\]) ;;
        \[*\]:*) port=${host##*\]:} ;;
        *:*) port=${host#*:} ;;
    esac
    case "$host" in
        '' | :* | *[[:space:][:cntrl:]%\\]*) die "$1 has no valid host. Nothing was changed" ;;
    esac
    case "$port" in
        *[!0-9]*) die "$1 has no valid port. Nothing was changed" ;;
    esac
}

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
    [ "$(cd "$DIST" && checksums "$name")" = "$(grep " $name\$" "$DIST/SHA256SUMS" || true)" ] ||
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
# DEPLOY_UNIT, RECOVER_UNIT, UNIT_DIR (permanent unit files), TRIAL_DIR (unit
# files in /run), TARGET_WANTS, PENDING (persistent recovery record under BASE),
# BACKUP_DIR (persistent pre-commit backups under BASE), IDENTITY, NEW_IDENTITY,
# OWNER (optional), REGISTRY (optional), NEW_REGISTRY (optional), and SCRATCH (a
# directory that recover removes), and defines ctl, render_unit,
# verify_recovered and one do_ACTION for each action.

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
is_enabled() { [ "$(ctl is-enabled "$1" 2>/dev/null || true)" = enabled ]; }
has_unit() { ctl cat "$1" >/dev/null 2>&1; }
current_release() { readlink "$BASE/current" 2>/dev/null || true; }

# http_probe [--pinned] BODY_FILE CURL_ARGS...
# Sets PROBE_CODE and PROBE_ERROR (what failed, for messages). Returns curl's
# exit status (0 only when the full transfer completes without error).
#
# --pinned is for requests to a given address: without it, a proxy from the
# environment or a curlrc could answer instead of that address.
http_probe() {
    local pinned='' body rc=0
    if [ "$1" = --pinned ]; then pinned=yes && shift; fi
    body=$1
    shift
    PROBE_CODE='' PROBE_ERROR='' PROBE_BLIND=''
    # curl accepts -q only as the first argument. --globoff: no [ ] or { } in a
    # URL is a pattern.
    PROBE_CODE=$(curl ${pinned:+-q --noproxy "*"} --globoff -sS -o "$body" -w '%{http_code}' --max-time 15 "$@") || rc=$?
    [ "$rc" = 0 ] || PROBE_ERROR="curl exit $rc"
    return "$rc"
}

# probe_program prints an okproxy program that has the command `probe`. Older
# releases do not have it.
probe_program() {
    local file
    for file in ./okproxy "${RELEASE:-$BASE/current}/bin/okproxy" "$BASE/current/bin/okproxy" "$BASE/previous/bin/okproxy"; do
        if [ -x "$file" ] && "$file" probe --help >/dev/null 2>&1; then
            printf '%s' "$file"
            return 0
        fi
    done
    return 1
}

# url_probe BODY_FILE URL [ADDRESS] is http_probe for a website. ADDRESS is
# where to connect for port 443, instead of what DNS says.
#
# The HTTPS of okproxy accepts only post-quantum hybrid key exchange, which the
# curl of many systems lacks (OpenSSL before 3.5). So okproxy itself asks. If no
# release here can, curl does, and PROBE_BLIND is set if a failure may only mean
# that this curl is too old.
url_probe() {
    local body=$1 url=$2 address=${3:-} program host rc=0
    case "$url" in
        [Hh][Tt][Tt][Pp][Ss]://*) ;;
        *)
            http_probe "$body" "$url"
            return
            ;;
    esac
    if program=$(probe_program); then
        PROBE_CODE='' PROBE_ERROR='' PROBE_BLIND=''
        PROBE_CODE=$("$program" probe --output "$body" ${address:+--connect "$address:443"} "$url") || rc=$?
        [ "$rc" = 0 ] || PROBE_ERROR="okproxy probe exit $rc"
        return "$rc"
    fi
    host=${url#*://}
    host=${host%%[/?#]*}
    set -- "$body" ${address:+--resolve "$host:443:$address"}
    if [ -n "$address" ]; then set -- --pinned "$@"; fi
    http_probe "$@" "$url" || rc=$?
    [ "$rc" = 35 ] || return "$rc" # 35: the TLS handshake failed
    # Asked for a hybrid group by name, a curl without it says so: 59 (unknown
    # group), 4 (not built in) or 2 (no such option).
    rc=0
    http_probe "$@" --curves X25519MLKEM768 "$url" || rc=$?
    case "$rc" in
        2 | 4 | 59)
            PROBE_BLIND=yes
            PROBE_ERROR="curl exit 35: this curl has no post-quantum key exchange (ML-KEM), which okproxy requires for HTTPS"
            ;;
    esac
    return "$rc"
}

# probe_die MESSAGE ends the action after a website check failed. It does not
# call a website broken that nobody here was able to ask.
probe_die() {
    [ -z "${PROBE_BLIND:-}" ] ||
        die "cannot check the website from this machine: neither curl nor an installed okproxy release can do post-quantum key exchange. This does not mean that the website is down. Install a curl with OpenSSL 3.5 or newer, or run 'update' with a current okproxy release"
    die "$1"
}

# is_tunnel_error_body FILE succeeds if FILE contains okproxy's own router error
# response (unknown domain, disconnected client, or unavailable metadata).
is_tunnel_error_body() {
    local text
    text=$(head -c 256 "$1" 2>/dev/null | tr -d '\r\n')
    case "$text" in
        "Unknown tunnel domain" | "Tunnel client not connected for "* | "Domain metadata unavailable")
            return 0
            ;;
    esac
    return 1
}

# status_matches CODE EXPECTED_CSV checks CODE against an explicit
# comma-separated list of 3-digit codes, or 2xx/3xx when EXPECTED_CSV is empty.
status_matches() {
    local code=$1 expected=${2:-}
    if [ -z "$expected" ]; then
        case "$code" in [23]??) return 0 ;; esac
        return 1
    fi
    case ",$expected," in
        *",$code,"*) return 0 ;;
    esac
    return 1
}

deploy_running() {
    case "$(ctl is-active "$DEPLOY_UNIT" 2>/dev/null)" in
        active | activating | deactivating) return 0 ;;
    esac
    return 1
}

# drop_secrets removes what an action may have left behind.
drop_secrets() {
    rm -rf "${BASE:?}/deploy/okproxy" "${BASE:?}/deploy/new.okproxy" "${BASE:?}/deploy/new-registry.json" \
        "${IDENTITY:?}.new" "${SCRATCH:?}"
    if [ -n "${REGISTRY:-}" ]; then rm -f "${REGISTRY:?}.new"; fi
}

# check_stale_pending refuses to start a new action over an interrupted commit,
# and cleans up an interrupted pre-commit trial (whose permanent files were
# never modified).
check_stale_pending() {
    [ -f "$PENDING" ] || return 0
    local COMMITTING=0
    # shellcheck source=/dev/null
    . "$PENDING"
    if [ "${COMMITTING:-0}" = 1 ]; then
        die "a previous deployment was interrupted during commit ($PENDING); run 'recover' first or check 'status'"
    fi
    say "Cleaning up stale pre-commit marker from an earlier interrupted run."
    rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
}

# check_upload verifies the upload. Only then may its program run, for example
# for the website checks before the change. scp may drop the execute permission.
check_upload() {
    checksums -c MANIFEST >/dev/null || return 1
    [ ! -f ./okproxy ] || chmod u+x ./okproxy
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
    check_upload || { drop_secrets && die "the upload is damaged; nothing was changed"; }
}

# detach ACTION runs the action as its own unit, which the loss of this session
# cannot touch, and shows its log.
detach() {
    local bash running=1 lines=0 text
    if deploy_running; then die "another deployment is running: see the action status"; fi
    check_stale_pending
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
    [ -f ./okproxy ] || die "no binary was uploaded: use fresh, install or update on your machine"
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

# snapshot_prior preserves the prior release symlink, unit, identity and enabled
# states before any permanent mutation so recover can restore every object.
snapshot_prior() {
    local unit
    HAD_CURRENT=0
    PREV_CURRENT=''
    HAD_UNIT=0
    HAD_IDENTITY=0
    HAD_REGISTRY=0
    MODIFY_IDENTITY=0
    MODIFY_REGISTRY=0
    PREV_ENABLED=''

    if [ -L "$BASE/current" ]; then
        HAD_CURRENT=1
        PREV_CURRENT=$(readlink "$BASE/current")
    fi
    if [ -n "$NEW_IDENTITY" ]; then MODIFY_IDENTITY=1; fi
    if [ -n "${NEW_REGISTRY:-}" ]; then MODIFY_REGISTRY=1; fi

    if [ -z "${DRY_RUN:-}" ]; then
        rm -rf "${BACKUP_DIR:?}"
        (umask 077 && mkdir -p "$BACKUP_DIR")
    fi
    if [ -f "$UNIT_DIR/$UNIT.service" ]; then
        HAD_UNIT=1
        if [ -z "${DRY_RUN:-}" ]; then
            cp -p "$UNIT_DIR/$UNIT.service" "$BACKUP_DIR/unit.service"
        fi
    fi
    if [ -f "$IDENTITY" ]; then
        HAD_IDENTITY=1
        if [ -z "${DRY_RUN:-}" ] && [ "$MODIFY_IDENTITY" = 1 ]; then
            (umask 077 && cp -p "$IDENTITY" "$BACKUP_DIR/identity.okproxy")
        fi
    fi
    if [ -n "${REGISTRY:-}" ] && [ -f "$REGISTRY" ]; then
        HAD_REGISTRY=1
    fi
    for unit in $OLD $NEW; do
        if is_enabled "$unit" && ! contains "$PREV_ENABLED" "$unit"; then
            PREV_ENABLED="${PREV_ENABLED:+$PREV_ENABLED }$unit"
        fi
    done
}

# write_pending COMMITTING records the persistent recovery state under BASE.
write_pending() {
    local committing=$1
    {
        printf 'OLD=%q\n' "$OLD"
        printf 'NEW=%q\n' "$NEW"
        printf 'COMMITTING=%q\n' "$committing"
        printf 'HAD_CURRENT=%q\n' "$HAD_CURRENT"
        printf 'PREV_CURRENT=%q\n' "$PREV_CURRENT"
        printf 'HAD_UNIT=%q\n' "$HAD_UNIT"
        printf 'HAD_IDENTITY=%q\n' "$HAD_IDENTITY"
        printf 'HAD_REGISTRY=%q\n' "$HAD_REGISTRY"
        printf 'MODIFY_IDENTITY=%q\n' "$MODIFY_IDENTITY"
        printf 'MODIFY_REGISTRY=%q\n' "$MODIFY_REGISTRY"
        printf 'PREV_ENABLED=%q\n' "$PREV_ENABLED"
    } | put "$PENDING" 600
    if [ -z "${DRY_RUN:-}" ]; then sync "$PENDING" 2>/dev/null || true; fi
}

# install_boot_recovery_unit ensures an interrupted commit recovers on boot
# before the service units start.
install_boot_recovery_unit() {
    local bash before='' u
    bash=$(command -v bash)
    for u in $OLD $NEW; do
        contains "$before" "$u.service" || before="$before $u.service"
    done
    put "$UNIT_DIR/$RECOVER_UNIT.service" 644 <<EOF
[Unit]
Description=okproxy interrupted-deployment recovery ($UNIT)
ConditionPathExists=$PENDING
Before=${before# }

[Service]
Type=oneshot
ExecStart=$(quote_words "$bash" "$BASE/deploy/$SELF" recover-boot)

[Install]
WantedBy=${TARGET_WANTS:-multi-user.target}
EOF
    run ctl daemon-reload || die "daemon-reload failed before commit"
    run ctl enable "$RECOVER_UNIT" || die "failed to enable boot recovery unit $RECOVER_UNIT"
}

# try STAGE "OLD UNITS" "NEW UNITS" needs RELEASE. List the most important unit
# first: it stops last and starts first.
try() {
    local unit reversed=''
    OLD=$2 NEW=$3
    snapshot_prior
    render_unit "$1" "$BASE/current/bin/okproxy" "$IDENTITY" "${REGISTRY:-}" | put "$UNIT_DIR/$UNIT.service.new" 644
    run ln -sfn "$RELEASE" "$BASE/current.new"
    write_pending 0
    if contains "$NEW" "$UNIT"; then
        render_unit "$1" "$RELEASE/bin/okproxy" "${NEW_IDENTITY:-$IDENTITY}" "${NEW_REGISTRY:-${REGISTRY:-}}" | put "$TRIAL_DIR/$UNIT.service" 644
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
    install_boot_recovery_unit
    write_pending 1
    if [ -n "$NEW_IDENTITY" ]; then run mv -f "$NEW_IDENTITY" "$IDENTITY"; fi
    if [ -n "${NEW_REGISTRY:-}" ]; then run mv -f "$NEW_REGISTRY" "$REGISTRY"; fi
    run mv -fT "$BASE/current.new" "$BASE/current"
    run mv -f "$UNIT_DIR/$UNIT.service.new" "$UNIT_DIR/$UNIT.service"
    run rm -f "${TRIAL_DIR:?}/${UNIT:?}.service"
    run ctl daemon-reload || die "daemon-reload failed during commit"
    # Enable first: a machine that stops in between must not come up with nothing.
    for unit in $NEW; do
        [ "$unit" = "${1:-}" ] || run ctl enable "$unit" ||
            die "failed to enable $unit during commit"
    done
    for unit in $OLD; do
        contains "$NEW" "$unit" || run ctl disable "$unit" ||
            die "failed to disable $unit during commit"
    done
    # A trial started with a staged NEW_REGISTRY would keep polling the removed
    # .new path after commit; restart onto the permanent unit and REGISTRY path.
    if [ -n "${NEW_REGISTRY:-}" ]; then
        stop_unit "$UNIT"
        start_unit "$UNIT"
        if [ -z "${DRY_RUN:-}" ]; then
            "$BASE/current/bin/okproxy" status --status-file "$STATUS_FILE" --wait 20s >/dev/null ||
                die "$UNIT did not become healthy after switching to permanent registry"
        fi
    fi
    # Only clear the recovery record once every permanent object and boot state
    # is committed.
    run rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
    if [ -n "$old" ] && [ "$old" != "$RELEASE" ]; then run ln -sfn "$old" "$BASE/previous"; fi
    old=$(readlink "$BASE/previous" || true)
    for dir in "$BASE"/releases/*; do
        [ ! -d "$dir" ] || [ "$dir" = "$RELEASE" ] || [ "$dir" = "$old" ] || run rm -rf "${dir:?}"
    done
}

# restore_permanent_state undoes every permanent change made by keep.
restore_permanent_state() {
    local unit units=''
    restore_failed=''
    enable_failed=''

    if [ "${MODIFY_IDENTITY:-0}" = 1 ]; then
        if [ "${HAD_IDENTITY:-0}" = 1 ]; then
            if [ -f "$BACKUP_DIR/identity.okproxy" ]; then
                if ! (
                    install -m 600 ${OWNER:+-o "$OWNER" -g "$OWNER"} "$BACKUP_DIR/identity.okproxy" "$IDENTITY.restore" &&
                    mv -f "$IDENTITY.restore" "$IDENTITY"
                ); then
                    rm -f "${IDENTITY:?}.restore"
                    restore_failed="$restore_failed identity"
                fi
            else
                restore_failed="$restore_failed identity(backup-missing)"
            fi
        else
            rm -f "${IDENTITY:?}" || restore_failed="$restore_failed identity"
        fi
    fi

    # Never downgrade an existing registry (monotonicity). Only remove a brand-new
    # registry staged during a failed first install.
    if [ "${MODIFY_REGISTRY:-0}" = 1 ] && [ "${HAD_REGISTRY:-0}" = 0 ] && [ -n "${REGISTRY:-}" ]; then
        rm -f "${REGISTRY:?}" || restore_failed="$restore_failed registry"
    fi

    if [ "${HAD_CURRENT:-0}" = 1 ]; then
        if ! (ln -sfn "$PREV_CURRENT" "$BASE/current.restore" && mv -fT "$BASE/current.restore" "$BASE/current"); then
            rm -f "${BASE:?}/current.restore"
            restore_failed="$restore_failed current-release"
        fi
    else
        rm -f "${BASE:?}/current" || restore_failed="$restore_failed current-release"
    fi

    if [ "${HAD_UNIT:-0}" = 1 ]; then
        if [ -f "$BACKUP_DIR/unit.service" ]; then
            if ! (cp -p "$BACKUP_DIR/unit.service" "$UNIT_DIR/$UNIT.service.restore" &&
                  mv -f "$UNIT_DIR/$UNIT.service.restore" "$UNIT_DIR/$UNIT.service"); then
                rm -f "${UNIT_DIR:?}/$UNIT.service.restore"
                restore_failed="$restore_failed unit-file"
            fi
        else
            restore_failed="$restore_failed unit-file(backup-missing)"
        fi
    else
        rm -f "${UNIT_DIR:?}/$UNIT.service" || restore_failed="$restore_failed unit-file"
    fi

    ctl daemon-reload || restore_failed="$restore_failed daemon-reload"

    for unit in $OLD $NEW; do
        contains "$units" "$unit" || units="$units $unit"
    done
    for unit in $units; do
        if contains "${PREV_ENABLED:-}" "$unit"; then
            ctl enable "$unit" || enable_failed="$enable_failed enable:$unit"
        elif has_unit "$unit"; then
            ctl disable "$unit" || enable_failed="$enable_failed disable:$unit"
        fi
    done

    if [ "${HAD_UNIT:-0}" = 0 ] && [ -f "$UNIT_DIR/$RECOVER_UNIT.service" ]; then
        ctl disable "$RECOVER_UNIT" 2>/dev/null || true
        rm -f "${UNIT_DIR:?}/$RECOVER_UNIT.service"
        ctl daemon-reload 2>/dev/null || true
    fi
}

# recover ends every deployment.
recover() {
    local unit failed='' stop_failed='' restore_failed='' enable_failed=''
    exec >>"$BASE/deploy.log" 2>&1
    if [ -f "$PENDING" ]; then
        # shellcheck source=/dev/null
        . "$PENDING"
        if [ -n "$OLD" ]; then say "Returning to [$OLD]"; else say "Cleaning up failed installation"; fi
        rm -f "${TRIAL_DIR:?}/${UNIT:?}.service" "${UNIT_DIR:?}/${UNIT:?}.service.new" "${BASE:?}/current.new" "${IDENTITY:?}.new"
        if [ -n "${REGISTRY:-}" ]; then rm -f "${REGISTRY:?}.new"; fi
        # Stop first: the old units need the ports and must not share files.
        for unit in $NEW; do
            ctl stop "$unit" || { say "Warning: $unit did not stop"; stop_failed="$stop_failed $unit"; }
        done
        if [ "${COMMITTING:-0}" = 1 ]; then
            restore_permanent_state
        else
            ctl daemon-reload || restore_failed="$restore_failed daemon-reload"
        fi
        if [ -z "$restore_failed" ] && [ -z "$enable_failed" ]; then
            for unit in $OLD; do
                ctl start "$unit" || { sleep 2 && ctl start "$unit"; } || failed="$failed $unit"
            done
        fi
        if [ -n "$restore_failed" ] || [ -n "$enable_failed" ] || [ -n "$stop_failed" ]; then
            say "MANUAL ACTION NEEDED: incomplete rollback (stop:$stop_failed restore:$restore_failed enable:$enable_failed); backup kept in $BACKUP_DIR"
        elif [ -n "$failed" ]; then
            rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
            say "MANUAL ACTION NEEDED: these units do not start:$failed"
        elif [ -n "$OLD" ]; then
            rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
            if verify_recovered; then
                say "The old state is back."
            else
                say "MANUAL ACTION NEEDED: previous files were restored, but recovered service failed health verification"
            fi
        else
            rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
            if ! is_active "$UNIT"; then
                say "No prior service was running; the failed installation was cleaned up."
            else
                say "MANUAL ACTION NEEDED: $UNIT is still active after cleanup"
            fi
        fi
    fi
    drop_secrets
    [ "$(tail -n 1 "$BASE/deploy.log")" = "RESULT: ok" ] || say "RESULT: failed"
}

# recover_boot reconciles an interrupted commit during system startup before
# the service units launch.
recover_boot() {
    local restore_failed='' enable_failed=''
    exec >>"$BASE/deploy.log" 2>&1
    [ -f "$PENDING" ] || return 0
    # shellcheck source=/dev/null
    . "$PENDING"
    say "Boot recovery: found interrupted deployment (committing=${COMMITTING:-0})"
    rm -f "${TRIAL_DIR:?}/${UNIT:?}.service" "${UNIT_DIR:?}/${UNIT:?}.service.new" "${BASE:?}/current.new" "${IDENTITY:?}.new"
    if [ -n "${REGISTRY:-}" ]; then rm -f "${REGISTRY:?}.new"; fi
    if [ "${COMMITTING:-0}" = 1 ]; then
        restore_permanent_state
        if [ -z "$restore_failed" ] && [ -z "$enable_failed" ]; then
            rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
            say "Boot recovery restored the previous permanent state."
        else
            say "MANUAL ACTION NEEDED: boot recovery failed (restore:$restore_failed enable:$enable_failed); backup kept in $BACKUP_DIR"
            return 1
        fi
    else
        rm -rf "${PENDING:?}" "${BACKUP_DIR:?}"
        say "Boot recovery cleaned up an interrupted pre-commit trial."
    fi
    drop_secrets
}

last_deployment() {
    if [ -f "$PENDING" ] && ! deploy_running; then
        local COMMITTING=0
        # shellcheck source=/dev/null
        . "$PENDING"
        if [ "${COMMITTING:-0}" = 1 ]; then
            say "WARNING: interrupted commit pending recovery ($PENDING). Run recover before deploying again."
        fi
    fi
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
        recover-boot) recover_boot ;;
        status)
            UPLOAD=$PWD
            case "$UPLOAD" in */.okproxy-upload) at_exit 'rm -rf "${UPLOAD:?}"' ;; esac
            do_status
            ;;
        *)
            # Whatever happens, no private key stays in the home directory.
            UPLOAD=$PWD
            if [ -z "${DRY_RUN:-}" ]; then
                [ "$UPLOAD" = "$BASE/deploy" ] ||
                    at_exit 'rm -f "${UPLOAD:?}/okproxy" "${UPLOAD:?}/new.okproxy"'
                detach "$1"
            else
                case "$UPLOAD" in
                    */.okproxy-upload)
                        at_exit 'rm -rf "${UPLOAD:?}"'
                        check_upload || die "the upload is damaged; nothing was changed"
                        ;;
                    *)
                        [ "$UPLOAD" = "$BASE/deploy" ] ||
                            at_exit 'rm -f "${UPLOAD:?}/okproxy" "${UPLOAD:?}/new.okproxy"'
                        ;;
                esac
                say "Dry run: the checks are real, but nothing is changed."
                "do_${1//-/_}"
            fi
            ;;
    esac
}
