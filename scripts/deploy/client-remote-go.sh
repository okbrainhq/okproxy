#!/usr/bin/env bash
# The part of client-go.sh that runs on the client machine: as root for a
# system unit, as the user for a user unit.
set -euo pipefail
cd "$(dirname "$0")"
. ./lib-go.sh
. ./settings

ROOT=${OKPROXY_TEST_ROOT:-} # tests only; sudo does not pass it on
SELF=client-remote-go.sh
UNIT=okproxy-client-go-$CLIENT_NAME
DEPLOY_UNIT=$UNIT-deploy
NEW_IDENTITY=''
RELEASE=''
if [ "$SCOPE" = system ]; then
    BASE=$ROOT/opt/okproxy-client-go/$CLIENT_NAME
    DATA=$ROOT/var/lib/okproxy-client
    UNIT_DIR=$ROOT/usr/local/lib/systemd/system # /run/systemd/system overrides it
    RUN=$ROOT/run
    TRIAL_DIR=$RUN/systemd/system
    OWNER=okproxy-client
    TARGET_WANTS=multi-user.target
    ctl() { systemctl "$@"; }
else
    BASE=$HOME/.local/share/okproxy-client-go/$CLIENT_NAME
    DATA=$HOME/.okproxy/go
    UNIT_DIR=$HOME/.local/share/systemd/user # XDG_RUNTIME_DIR overrides it
    export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
    RUN=$XDG_RUNTIME_DIR
    TRIAL_DIR=$RUN/systemd/user
    OWNER=''
    TARGET_WANTS=default.target
    ctl() { systemctl --user "$@"; }
fi
PENDING=$RUN/$UNIT-pending
IDENTITY=$DATA/$CLIENT_NAME.okproxy
STATUS_FILE=$RUN/$UNIT/status.json
SCRATCH=$BASE/scratch

# render_unit STAGE BINARY IDENTITY
render_unit() {
    local args
    args=("$2" client --identity "$3" --target "$TARGET" --status-file "$STATUS_FILE"
        --parallel-sockets "$PARALLEL_SOCKETS")
    [ "$MULTIPATH" != yes ] || args+=(--multipath)
    [ "$PRESERVE_HOST" != yes ] || args+=(--preserve-host)
    [ -z "$OWNER" ] || args+=(--lock-dir "$DATA/locks")
    cat <<UNIT
# Written by client-go.sh. Do not edit: the next deployment replaces it.
[Unit]
Description=okproxy tunnel client (Go, $CLIENT_NAME)
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
${OWNER:+User=$OWNER
Group=$OWNER
}ExecStart=$(quote_words "${args[@]}")
Restart=always
RestartSec=5
# 2: wrong settings or identity. Trying again cannot help.
RestartPreventExitStatus=2
TimeoutStopSec=20
RuntimeDirectory=$UNIT
RuntimeDirectoryMode=0700
UMask=0077
NoNewPrivileges=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
UNIT
    # A user manager cannot set up these.
    [ -z "$OWNER" ] || cat <<UNIT
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=$DATA/locks
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectClock=true
ProtectControlGroups=true
ProtectHostname=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectProc=invisible
RemoveIPC=true
UNIT
    cat <<UNIT

[Install]
WantedBy=$TARGET_WANTS
UNIT
}

connected() { "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" "$@"; }

# public_works TRIES asks through the internet, so it also proves the server side.
public_works() {
    local code try=1
    [ -n "$CHECK_URL" ] || return 0
    while :; do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$CHECK_URL" || true)
        case "$code" in [234]??) return 0 ;; esac
        [ "$try" -lt "$1" ] || break
        try=$((try + 1))
        sleep 3
    done
    say "$CHECK_URL answers $code"
    return 1
}

prepare_files() {
    local text
    if [ -n "$OWNER" ]; then
        id "$OWNER" >/dev/null 2>&1 ||
            run useradd --system --no-create-home --shell /usr/sbin/nologin "$OWNER"
        run install -d -m 755 "$DATA"
        run install -d -m 700 -o "$OWNER" -g "$OWNER" "$DATA/locks"
    else
        run install -d -m 700 "$DATA"
    fi
    [ -n "$RELEASE" ] || add_release
    [ -f new.okproxy ] || return 0
    if cmp -s new.okproxy "$IDENTITY"; then
        say "The identity is unchanged."
        return 0
    fi
    text=$(okp ca inspect new.okproxy) || die "the identity is damaged"
    printf '%s\n' "$text" | grep -Eq '^ *role +client$' || die "this is not a client identity"
    ! printf '%s\n' "$text" | grep -q EXPIRED || die "the identity has expired"
    NEW_IDENTITY=$IDENTITY.new
    run install -m 600 ${OWNER:+-o "$OWNER" -g "$OWNER"} new.okproxy "$NEW_IDENTITY"
}

# Without a working address before the change, a failure after it means nothing.
before_change() {
    public_works 1 || die "the address does not work now, before the change; nothing was changed"
}

switch() { # "OLD UNITS"
    try client "$1" "$UNIT"
    if [ -z "${DRY_RUN:-}" ]; then
        say "Waiting for the tunnel (up to 60 s)"
        connected --wait 60s || die "the client did not connect"
        public_works 10 || die "the address does not work"
        sleep 5
        connected >/dev/null || die "the client did not stay connected"
    fi
    keep
}

do_install() {
    local old=''
    if [ "$SCOPE" = user ]; then
        [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" = yes ] || run loginctl enable-linger ||
            say "Warning: the client stops when you log out: sudo loginctl enable-linger $(id -un)"
    fi
    prepare_files
    [ -f "$IDENTITY" ] || [ -n "$NEW_IDENTITY" ] || die "IDENTITY is not set"
    if [ -n "$OLD_UNIT" ]; then
        has_unit "$OLD_UNIT" || die "there is no unit $OLD_UNIT (OLD_UNIT)"
        if is_active "$OLD_UNIT"; then old=$OLD_UNIT; fi
    fi
    if is_active "$UNIT"; then old="$old $UNIT"; fi
    [ -z "$old" ] || before_change
    switch "${old# }"
    say "The client $CLIENT_NAME is connected and starts at boot."
}

do_update() {
    has_unit "$UNIT" || die "the client is not installed: use install"
    if [ "$PREVIOUS" = yes ]; then use_previous_release; fi
    prepare_files
    if is_active "$UNIT"; then
        # A new registry may have ended the old identity already.
        [ -n "$NEW_IDENTITY" ] || before_change
        switch "$UNIT"
    else
        switch ""
    fi
}

# do_uninstall gives the tunnel back to OLD_UNIT, if there is one.
do_uninstall() {
    run ctl disable --now "$UNIT" || say "Warning: $UNIT could not be disabled"
    run rm -f "${UNIT_DIR:?}/$UNIT.service" "${TRIAL_DIR:?}/$UNIT.service" "${IDENTITY:?}"
    run ctl daemon-reload
    if [ -n "$OLD_UNIT" ] && has_unit "$OLD_UNIT"; then
        run ctl enable --now "$OLD_UNIT" || die "$OLD_UNIT does not start"
        say "$OLD_UNIT runs again."
    fi
    run rm -rf "${BASE:?}/releases" "${BASE:?}/current" "${BASE:?}/previous"
    say "Removed $UNIT and its identity file. Revoke the identity if the machine is given away."
}

do_status() {
    local unit
    RELEASE=$(current_release)
    say "Release: ${RELEASE##*/}"
    for unit in "$UNIT" $OLD_UNIT; do
        say "Unit:    $unit $(ctl is-active "$unit" 2>/dev/null || true), at boot $(ctl is-enabled "$unit" 2>/dev/null || true)"
    done
    if [ -n "$RELEASE" ]; then connected || true; fi
    last_deployment
}

target_main "$@"
