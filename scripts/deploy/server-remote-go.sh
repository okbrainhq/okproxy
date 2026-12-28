#!/usr/bin/env bash
# The part of server-go.sh that runs as root on the server. After the first
# installation it also works there without SSH:
#   sudo bash /opt/okproxy-go/deploy/server-remote-go.sh status|rollback|...
set -euo pipefail
cd "$(dirname "$0")"
. ./lib-go.sh
. ./settings

ROOT=${OKPROXY_TEST_ROOT:-} # tests only; sudo does not pass it on
SELF=server-remote-go.sh
BASE=$ROOT/opt/okproxy-go
DATA=$ROOT/var/lib/okproxy
UNIT=okproxy-go
DEPLOY_UNIT=okproxy-go-deploy
UNIT_DIR=$ROOT/usr/local/lib/systemd/system # /run/systemd/system overrides it
TRIAL_DIR=$ROOT/run/systemd/system
PENDING=$ROOT/run/okproxy-go-pending
IDENTITY=$DATA/server.okproxy
NEW_IDENTITY=''
SCRATCH=$DATA/caddy-import
RELEASE=''
REGISTRY=$DATA/registry.json
STATUS_FILE=$ROOT/run/okproxy/status.json
LEGACY_DIR=${LEGACY_DIR:-/var/lib/okproxy/current}
CADDY_DATA=${CADDY_DATA:-/var/lib/caddy/.local/share/caddy}
CADDYFILE=${CADDYFILE:-/etc/caddy/Caddyfile}
NODE=okproxy
CADDY=caddy

ctl() { systemctl "$@"; }

# The server moves through four stages. rollback goes one step back.
#   side    next to the Node server, on loopback ports
#   legacy  live behind Caddy, and still accepts the old Node clients
#   proxy   live behind Caddy
#   edge    live, with its own HTTPS instead of Caddy
stage_now() { sed -n 's/^# stage: //p' "$UNIT_DIR/$UNIT.service" 2>/dev/null || true; }

# render_unit STAGE BINARY IDENTITY
render_unit() {
    local args conflicts='' capability='' writable='' domain
    args=("$2" server --identity "$3" --registry "$REGISTRY" --status-file "$STATUS_FILE")
    case "$1" in
        side) args+=(--tls-addr 127.0.0.1:9444 --behind-proxy --http-addr 127.0.0.1:8081) ;;
        legacy | proxy) args+=(--tls-addr :9443 --behind-proxy --http-addr 127.0.0.1:8080) ;;
        edge)
            args+=(--tls-addr :9443 --edge --edge-http-addr :80 --edge-https-addr :443
                --edge-state-dir "$DATA/acme" --accept-tos)
            [ -z "$ACME_CONTACT" ] || args+=(--acme-contact "$ACME_CONTACT")
            [ -z "$ACME_DIRECTORY" ] || args+=(--acme-directory "$ACME_DIRECTORY")
            capability=CAP_NET_BIND_SERVICE
            writable=$DATA/acme
            ;;
    esac
    if [ "$1" = legacy ] || { [ "$1" = side ] && [ -d "$LEGACY_DIR" ]; }; then
        args+=(--legacy-dir "$LEGACY_DIR")
        for domain in $LIVE_DOMAINS; do args+=(--legacy-handover "$domain"); done
    fi
    if [ "$1" != edge ] && [ "$FORWARD_CLIENT_IP" = yes ]; then args+=(--forward-client-ip); fi
    # Only one of them can own the ports, whatever starts first after a boot.
    [ "$1" = side ] || conflicts=$NODE.service
    [ "$1" != edge ] || conflicts="$conflicts $CADDY.service"

    cat <<UNIT
# Written by server-go.sh. Do not edit: the next deployment replaces it.
# stage: $1
[Unit]
Description=okproxy tunnel server (Go, $1)
Wants=network-online.target
After=network-online.target${conflicts:+ $conflicts}
Conflicts=$conflicts
StartLimitIntervalSec=0

[Service]
Type=exec
User=okproxy
Group=okproxy
ExecStart=$(quote_words "${args[@]}")
Restart=always
RestartSec=2
TimeoutStopSec=20
RuntimeDirectory=okproxy
RuntimeDirectoryMode=0700
UMask=0077
LimitNOFILE=65536

NoNewPrivileges=true
CapabilityBoundingSet=$capability
AmbientCapabilities=$capability
ProtectSystem=strict
ReadWritePaths=$writable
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
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
UNIT
}

# --------------------------------------------------------------------- checks

check_settings() {
    local tool domain
    clean_values LEGACY_DIR LIVE_DOMAINS ACME_CONTACT ACME_DIRECTORY
    for domain in $LIVE_DOMAINS; do
        case "$domain" in
            *[!a-z0-9.-]* | -*) die "bad domain in LIVE_DOMAINS: $domain" ;;
        esac
    done
    for tool in curl systemctl runuser; do
        command -v "$tool" >/dev/null || die "$tool is not installed on the server"
    done
}

require_stage() {
    local stage
    stage=$(stage_now)
    contains "$1" "${stage:-none}" || die "the server is in stage '${stage:-none}', this action needs: $1. $2"
}

# expected_sessions [WAIT] succeeds if all EXPECT_SESSIONS are connected.
expected_sessions() {
    local args=() name
    [ -z "${1:-}" ] || args+=(--wait "$1")
    for name in $EXPECT_SESSIONS; do args+=(--expect "$name"); done
    "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" "${args[@]}"
}

http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true; }

# domain_answers DOMAIN STAGE asks like a visitor: through the local HTTPS port
# if there is one, and through the loopback port behind the proxy.
domain_answers() {
    local code
    if [ "$2" = edge ] || is_active "$CADDY"; then
        code=$(http_code --resolve "$1:443:127.0.0.1" "https://$1/")
        case "$code" in [234]??) ;; *) say "https://$1/ answers $code" && return 1 ;; esac
    fi
    if [ "$2" != edge ]; then
        code=$(http_code -H "Host: $1" -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/)
        case "$code" in [234]??) ;; *) say "$1 answers $code on port 8080" && return 1 ;; esac
    fi
}

domains_answer() { # STAGE TRIES
    local domain try
    for domain in $LIVE_DOMAINS; do
        try=1
        until domain_answers "$domain" "$1"; do
            [ "$try" -lt "$2" ] || return 1
            try=$((try + 1))
            sleep 2
        done
    done
}

# before_change STAGE: a gate proves nothing if it could not succeed before.
before_change() {
    [ -n "$LIVE_DOMAINS" ] && [ -n "$EXPECT_SESSIONS" ] ||
        die "set LIVE_DOMAINS and EXPECT_SESSIONS: they prove that the clients came back"
    domains_answer "$1" 1 || die "a domain does not work now, before the change; nothing was changed"
}

gate() { # STAGE
    local tries=10
    [ "$1" != edge ] || tries=40 # a new certificate may take a minute
    if [ -n "${DRY_RUN:-}" ]; then
        say "  would wait up to 90 s for the sessions [$EXPECT_SESSIONS] and the domains [$LIVE_DOMAINS]"
        return
    fi
    say "Waiting for the clients (up to 90 s)"
    expected_sessions 90s || die "not all expected sessions came back"
    domains_answer "$1" "$tries" || die "not all domains work"
    # A server that restarts again and again can look fine for a moment.
    sleep 5
    expected_sessions 15s >/dev/null || die "the sessions did not stay connected"
    say "The gate is passed."
}

# ------------------------------------------------------------- files and ports

generation() { okp ca inspect "$1" | sed -n 's/^generation //p'; }

prepare_files() {
    if ! id okproxy >/dev/null 2>&1; then
        run useradd --system --no-create-home --shell /usr/sbin/nologin okproxy
    fi
    run install -d -m 755 "$DATA"
    run install -d -m 700 -o okproxy -g okproxy "$DATA/acme"
    [ -n "$RELEASE" ] || add_release
    install_identity
    install_registry
}

install_identity() {
    local text
    [ -f new.okproxy ] || return 0
    if cmp -s new.okproxy "$IDENTITY"; then
        say "The server identity is unchanged."
        return 0
    fi
    text=$(okp ca inspect new.okproxy) || die "the server identity is damaged"
    printf '%s\n' "$text" | grep -Eq '^ *role +server$' || die "this is not a server identity"
    ! printf '%s\n' "$text" | grep -q EXPIRED || die "the server identity has expired"
    NEW_IDENTITY=$IDENTITY.new
    run install -m 600 -o okproxy -g okproxy new.okproxy "$NEW_IDENTITY"
    say "New server identity"
}

# install_registry never goes back to an older list: that would undo revocations.
install_registry() {
    local new old=0
    [ -f new-registry.json ] || return 0
    if cmp -s new-registry.json "$REGISTRY"; then
        say "The registry is unchanged."
        return 0
    fi
    new=$(generation new-registry.json) || die "the registry is damaged"
    [ -n "$new" ] || die "this is not a registry"
    if [ -f "$REGISTRY" ]; then old=$(generation "$REGISTRY") || die "the installed registry is damaged"; fi
    [ "$new" -gt "$old" ] || die "the server has registry generation $old, this file has $new"
    [ ! -f "$REGISTRY" ] || run cp -p "$REGISTRY" "$REGISTRY.previous"
    run install -m 644 new-registry.json "$REGISTRY.new"
    run sync "$REGISTRY.new"
    run mv -f "$REGISTRY.new" "$REGISTRY"
    say "Registry generation $new (was $old)"
}

ufw_rules() {
    local rules
    rules=$(ufw show added 2>/dev/null) && [ -n "$rules" ] || die "cannot read the UFW rules. No rule was changed"
    printf '%s\n' "$rules"
}
ufw_allows() { grep -Eq "^ufw allow $1(/tcp)?( comment .*)?\$" <<<"$(ufw_rules)"; }
ufw_blocks() { grep -Eiw 'deny|reject' <<<"$(ufw_rules)"; }

# open_ports PORT... only ever adds rules, and only to an active firewall.
open_ports() {
    local port missing=''
    command -v ufw >/dev/null || return 0
    case "$(LC_ALL=C ufw status)" in "Status: active"*) ;; *) return 0 ;; esac
    ufw_rules >/dev/null
    for port in "$@"; do ufw_allows "$port" || missing="$missing $port"; done
    [ -n "$missing" ] || return 0
    ! ufw_blocks || die "UFW has the deny or reject rules above. Allow$missing by hand: ufw allow PORT/tcp"
    for port in $missing; do run ufw allow "$port/tcp"; done
}

# ssh_ports prints nothing if it cannot be sure.
ssh_ports() {
    local port listening configured both=''
    if [ -n "$SSH_PORT" ]; then
        echo "$SSH_PORT"
        return
    fi
    configured=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | sort -u | tr '\n' ' ')
    listening=$(ss -tlnH 2>/dev/null | awk '{ sub(/.*:/, "", $4); print $4 }' | sort -u | tr '\n' ' ')
    for port in $configured; do
        if contains "$listening" "$port"; then both="$both $port"; fi
    done
    echo "${both:-$configured}"
}

# -------------------------------------------------------------------- actions

do_install() {
    check_settings
    require_stage "none side" "It is live already: use update."
    if [ -d "$LEGACY_DIR" ]; then check_legacy_files; fi
    prepare_files
    [ -f "$IDENTITY" ] || [ -n "$NEW_IDENTITY" ] || die "SERVER_IDENTITY is not set"
    [ -f "$REGISTRY" ] || [ -n "${DRY_RUN:-}" ] || die "REGISTRY is not set"
    if is_active "$UNIT"; then try side "$UNIT" "$UNIT"; else try side "" "$UNIT"; fi
    if [ -z "${DRY_RUN:-}" ]; then
        "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --wait 20s || die "the server is not healthy"
    fi
    # The test instance does not start at boot: only one server owns that.
    keep "$UNIT"
    say "The Go server runs on 127.0.0.1:9444 and 127.0.0.1:8081. The live system was not touched."
}

check_legacy_files() {
    local file
    for file in certs/server-key.pem certs/server-cert.pem ca/ca-cert.pem ca/issued-domains.json; do
        [ -f "$LEGACY_DIR/$file" ] || die "$LEGACY_DIR/$file is missing (LEGACY_DIR)"
    done
    [ -f "$LEGACY_DIR/ca/crl.txt" ] ||
        die "$LEGACY_DIR/ca/crl.txt is missing. If no old client was ever revoked, create it as an empty file"
}

# check_node makes sure that the Go server can stand in for the Node server.
check_node() {
    local command
    is_active "$NODE" || die "the Node server ($NODE) is not running"
    command=" $(ctl show -p ExecStart --value "$NODE") "
    case "$command" in
        *" --cert-bound-domains "*) ;;
        *) die "the Node server runs without --cert-bound-domains; the Go server cannot replace that mode" ;;
    esac
    case "$command" in
        *" --key $LEGACY_DIR/certs/server-key.pem "*) ;;
        *) die "the Node server does not use the key in $LEGACY_DIR: set LEGACY_DIR" ;;
    esac
    check_legacy_files
}

do_cutover() {
    check_settings
    require_stage side "Run install first."
    RELEASE=$(current_release)
    "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" ||
        die "the test instance is not healthy: run install again"
    open_ports 9443
    if has_unit "$NODE"; then
        check_node
        before_change legacy
        try legacy "$NODE $UNIT" "$UNIT"
        gate legacy
    else
        # No client can be connected yet, so only the server itself is checked.
        say "There is no Node server here: going live without legacy mode."
        LIVE_DOMAINS='' EXPECT_SESSIONS=''
        try proxy "$UNIT" "$UNIT"
        gate proxy
    fi
    keep
    say "The Go server is live. The way back: rollback"
}

do_update() {
    local stage
    check_settings
    stage=$(stage_now)
    require_stage "legacy proxy edge" "Run install."
    RELEASE=$(current_release)
    before_change "$stage"
    expected_sessions || die "not all EXPECT_SESSIONS are connected now; nothing was changed"
    RELEASE=''
    if [ "$PREVIOUS" = yes ]; then use_previous_release; fi
    prepare_files
    try "$stage" "$UNIT" "$UNIT"
    gate "$stage"
    keep
}

do_registry() {
    local text='' new
    RELEASE=$(current_release)
    [ -n "$RELEASE" ] || die "run install first"
    [ -f new-registry.json ] || die "REGISTRY is not set"
    install_registry
    is_active "$UNIT" && [ -z "${DRY_RUN:-}" ] || return 0
    new=$(generation "$REGISTRY")
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if text=$("$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE") &&
            printf '%s\n' "$text" | grep -qx "generation $new"; then
            say "The server uses generation $new now."
            return 0
        fi
        sleep 2
    done
    printf '%s\n' "$text"
    if [ -f "$REGISTRY.previous" ]; then
        # The running server kept its old list. A restart must find the same.
        mv -f "$REGISTRY.previous" "$REGISTRY"
    fi
    die "the server did not accept the registry; the previous file is back"
}

do_end_legacy() {
    local text
    check_settings
    require_stage legacy ""
    RELEASE=$(current_release)
    text=$(expected_sessions) || die "not all EXPECT_SESSIONS are connected; nothing was changed"
    if printf '%s\n' "$text" | grep '^session legacy:'; then
        die "the old clients above are still connected and would be cut off"
    fi
    before_change proxy
    try proxy "$UNIT" "$UNIT"
    gate proxy
    keep
    say "Old Node clients are not accepted any more. The way back: rollback"
}

do_edge() {
    local old=$UNIT other imported domain
    check_settings
    require_stage proxy "End the legacy mode first."
    [ "$ACCEPT_TOS" = yes ] || die "set ACCEPT_TOS=yes if you agree to the terms of the certificate authority"
    RELEASE=$(current_release)
    before_change proxy
    if is_active "$CADDY"; then
        [ -f "$CADDYFILE" ] || die "$CADDYFILE is missing (CADDYFILE): cannot see what else Caddy serves"
        other=$(grep -En '^[[:space:]]*(reverse_proxy|root|file_server|php_fastcgi|respond|import)\b' "$CADDYFILE" |
            grep -Ev 'reverse_proxy (127\.0\.0\.1|localhost):8080$' || true)
        [ -z "$other" ] || die "Caddy also serves other sites, which would stop:
$other"
        old="$UNIT $CADDY"
        # The service user cannot read Caddy's directory, so it gets a copy.
        run install -d -m 700 "$SCRATCH"
        run cp -R "$CADDY_DATA/certificates" "$SCRATCH/"
        run chown -R okproxy:okproxy "$SCRATCH"
        imported=$(run runuser -u okproxy -- "$RELEASE/bin/okproxy" server --edge-state-dir "$DATA/acme" --import-caddy "$SCRATCH") ||
            die "the certificates of Caddy cannot be imported"
        say "$imported"
        for domain in $LIVE_DOMAINS; do
            [ -n "${DRY_RUN:-}" ] || contains "$imported" "$domain" ||
                die "Caddy has no certificate for $domain in CADDY_DATA; nothing was changed"
        done
    fi
    open_ports 80 443 9443
    try edge "$old" "$UNIT"
    gate edge
    keep
    say "okproxy serves HTTPS itself. Caddy is stopped, its data is unchanged. The way back: rollback"
}

# do_rollback is a decision of the owner, so it does not insist on clients.
do_rollback() {
    local stage
    check_settings
    stage=$(stage_now)
    require_stage "legacy proxy edge" "There is nothing to go back to."
    RELEASE=$(current_release)
    case "$stage" in
        edge)
            has_unit "$CADDY" || die "Caddy is not installed any more"
            try proxy "$UNIT" "$UNIT $CADDY"
            ;;
        proxy)
            check_legacy_files
            try legacy "$UNIT" "$UNIT"
            ;;
        legacy)
            has_unit "$NODE" || die "the Node server is not installed any more"
            if grep '^session dual:' <<<"$(expected_sessions || true)"; then
                say "Warning: the Go clients above cannot connect to the Node server."
            fi
            try side "$UNIT" "$NODE"
            ;;
    esac
    if [ -z "${DRY_RUN:-}" ]; then local_answer || die "nothing answers on port 8080"; fi
    keep
    say "Back from stage $stage. Now active: $NEW"
}

local_answer() {
    local unit
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        sleep 2
        for unit in $NEW; do is_active "$unit" || continue 2; done
        [ "$(http_code http://127.0.0.1:8080/)" = 000 ] || return 0
    done
    return 1
}

# do_firewall turns UFW on. The order matters: a failure at any point must not
# leave a server that denies everything and does not allow SSH.
do_firewall() {
    local port ports
    command -v ufw >/dev/null || die "ufw is not installed"
    ports=$(ssh_ports)
    [ -n "$ports" ] || die "cannot find the SSH port: set SSH_PORT. Nothing was changed"
    ufw_rules >/dev/null
    ! ufw_blocks || die "UFW has the deny or reject rules above: check them by hand. Nothing was changed"
    for port in $ports 80 443 9443; do run ufw allow "$port/tcp"; done
    for port in $ports; do
        [ -n "${DRY_RUN:-}" ] || ufw_allows "$port" || die "UFW does not allow the SSH port $port; it was not enabled"
    done
    run ufw default allow outgoing
    run ufw default deny incoming
    run ufw --force enable
    say "UFW is on. It allows SSH ($ports), 80, 443 and 9443."
}

do_status() {
    local unit
    RELEASE=$(current_release)
    say "Stage:   $(stage_now)"
    say "Release: ${RELEASE##*/}"
    for unit in "$NODE" "$UNIT" "$CADDY"; do
        say "Unit:    $unit $(ctl is-active "$unit" 2>/dev/null || true), at boot $(ctl is-enabled "$unit" 2>/dev/null || true)"
    done
    if [ -n "$RELEASE" ]; then
        "$RELEASE/bin/okproxy" ca inspect "$IDENTITY" | grep -E '^ *expires ' || true
        "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" || true
    fi
    last_deployment
}

target_main "$@"
