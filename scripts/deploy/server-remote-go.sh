#!/usr/bin/env bash
# The part of server-go.sh that runs as root on the server. After the first
# installation it also works there without SSH:
#   sudo bash /opt/okproxy-go/deploy/server-remote-go.sh status|recover|rollback|...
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
RECOVER_UNIT=okproxy-recovery-go
UNIT_DIR=$ROOT/usr/local/lib/systemd/system # /run/systemd/system overrides it
TRIAL_DIR=$ROOT/run/systemd/system
TARGET_WANTS=multi-user.target
PENDING=$BASE/pending.state
BACKUP_DIR=$BASE/rollback-backup
OWNER=okproxy
IDENTITY=$DATA/server.okproxy
NEW_IDENTITY=''
SCRATCH=$DATA/caddy-import
RELEASE=''
REGISTRY=$DATA/registry.json
NEW_REGISTRY=''
STATUS_FILE=$ROOT/run/okproxy/status.json
LEGACY_DIR_RAW=${LEGACY_DIR:-}
CADDY_DATA_RAW=${CADDY_DATA:-}
CADDYFILE_RAW=${CADDYFILE:-}
LEGACY_DIR=${LEGACY_DIR:-/var/lib/okproxy/current}
CADDY_DATA=${CADDY_DATA:-/var/lib/caddy/.local/share/caddy}
CADDYFILE=${CADDYFILE:-/etc/caddy/Caddyfile}
NODE=okproxy
CADDY=caddy

ctl() { systemctl "$@"; }

# The server moves through stages. A fresh Go-only install starts directly in
# `edge` without Node or Caddy.
#   side    next to the Node server, on loopback ports
#   legacy  live behind Caddy, and still accepts the old Node clients
#   proxy   live behind Caddy
#   edge    live, with its own HTTPS (ports 80/443 + tunnel 9443)
stage_now() { sed -n 's/^# stage: //p' "$UNIT_DIR/$UNIT.service" 2>/dev/null || true; }

# render_unit STAGE BINARY IDENTITY [REGISTRY_PATH]
render_unit() {
    local reg=${4:-$REGISTRY}
    local args conflicts='' capability='' writable='' domain
    args=("$2" server --identity "$3" --registry "$reg" --status-file "$STATUS_FILE")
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
    # Only add Conflicts for legacy/Caddy units when present or in legacy stages.
    if [ "$1" != side ]; then
        if [ "$1" != edge ] || has_unit "$NODE"; then conflicts=$NODE.service; fi
    fi
    if [ "$1" = edge ] && has_unit "$CADDY"; then
        conflicts="${conflicts:+$conflicts }$CADDY.service"
    fi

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

# verify_recovered checks that restored OLD units are active and, when UNIT is
# among them, that the restored Go server actually reports healthy.
verify_recovered() {
    local unit rel
    for unit in $OLD; do
        if ! is_active "$unit"; then
            say "Recovered unit $unit is not active"
            return 1
        fi
    done
    if contains "$OLD" "$UNIT"; then
        rel=$(current_release)
        if [ -z "$rel" ] || [ ! -x "$rel/bin/okproxy" ]; then
            say "Recovered release is missing"
            return 1
        fi
        if ! "$rel/bin/okproxy" status --status-file "$STATUS_FILE" --wait 15s >/dev/null; then
            say "Recovered $UNIT did not become healthy"
            return 1
        fi
    fi
}

# --------------------------------------------------------------------- checks

check_live_checks() {
    local entry target codes domain path
    for entry in ${LIVE_CHECKS:-}; do
        case "$entry" in
            *=*) ;;
            *) die "bad entry in LIVE_CHECKS (want domain[/path]=code[,code...]): $entry" ;;
        esac
        target=${entry%%=*}
        codes=${entry#*=}
        case "$target" in
            */*) domain=${target%%/*}; path=/${target#*/} ;;
            *) domain=$target; path=/ ;;
        esac
        case "$domain" in
            '' | *[!a-z0-9.-]* | -*) die "bad domain in LIVE_CHECKS: $domain" ;;
        esac
        contains "$LIVE_DOMAINS" "$domain" || die "domain $domain in LIVE_CHECKS is not in LIVE_DOMAINS"
        case "$path" in
            /*) ;;
            *) die "bad path in LIVE_CHECKS: $entry" ;;
        esac
        grep -Eq '^[0-9]{3}(,[0-9]{3})*$' <<<"$codes" ||
            die "bad status code list in LIVE_CHECKS: $entry"
    done
}

check_settings() {
    local tool domain
    clean_values LEGACY_DIR LIVE_DOMAINS LIVE_CHECKS ACME_CONTACT ACME_DIRECTORY
    for domain in $LIVE_DOMAINS; do
        case "$domain" in
            *[!a-z0-9.-]* | -*) die "bad domain in LIVE_DOMAINS: $domain" ;;
        esac
    done
    check_live_checks
    for tool in curl systemctl; do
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

# domain_check_spec DOMAIN sets CHECK_PATH (default /) and CHECK_CODES (default
# empty, meaning 2xx/3xx).
domain_check_spec() {
    local entry target domain
    CHECK_PATH=/
    CHECK_CODES=''
    for entry in ${LIVE_CHECKS:-}; do
        target=${entry%%=*}
        case "$target" in
            */*) domain=${target%%/*} ;;
            *) domain=$target ;;
        esac
        if [ "$domain" = "$1" ]; then
            case "$target" in
                */*) CHECK_PATH=/${target#*/} ;;
                *) CHECK_PATH=/ ;;
            esac
            CHECK_CODES=${entry#*=}
            return 0
        fi
    done
}

# domain_answers DOMAIN STAGE verifies a complete HTTP transfer and expected
# status code (default 2xx/3xx, rejecting okproxy's own router error bodies).
domain_answers() {
    local body
    domain_check_spec "$1"
    body=$(mktemp)
    if [ "$2" = edge ] || is_active "$CADDY"; then
        if ! url_probe "$body" "https://$1$CHECK_PATH" 127.0.0.1; then
            rm -f "${body:?}"
            say "https://$1$CHECK_PATH transfer failed ($PROBE_ERROR, status ${PROBE_CODE:-none})"
            return 1
        fi
        if is_tunnel_error_body "$body"; then
            rm -f "${body:?}"
            say "https://$1$CHECK_PATH returned tunnel error ($PROBE_CODE)"
            return 1
        fi
        if ! status_matches "$PROBE_CODE" "$CHECK_CODES"; then
            rm -f "${body:?}"
            say "https://$1$CHECK_PATH answers $PROBE_CODE (expected ${CHECK_CODES:-2xx/3xx})"
            return 1
        fi
    fi
    if [ "$2" != edge ]; then
        if ! http_probe --pinned "$body" -H "Host: $1" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:8080$CHECK_PATH"; then
            rm -f "${body:?}"
            say "$1$CHECK_PATH transfer failed on port 8080 ($PROBE_ERROR, status ${PROBE_CODE:-none})"
            return 1
        fi
        if is_tunnel_error_body "$body"; then
            rm -f "${body:?}"
            say "$1$CHECK_PATH returned tunnel error on port 8080 ($PROBE_CODE)"
            return 1
        fi
        if ! status_matches "$PROBE_CODE" "$CHECK_CODES"; then
            rm -f "${body:?}"
            say "$1$CHECK_PATH answers $PROBE_CODE on port 8080 (expected ${CHECK_CODES:-2xx/3xx})"
            return 1
        fi
    fi
    rm -f "${body:?}"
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
    domains_answer "$1" 1 || probe_die "a domain does not work now, before the change; nothing was changed"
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
    domains_answer "$1" "$tries" || probe_die "not all domains work"
    # A server that restarts again and again can look fine for a moment.
    sleep 5
    expected_sessions 15s >/dev/null || die "the sessions did not stay connected"
    say "The gate is passed."
}

# ------------------------------------------------------------- files and ports

generation() { okp ca inspect "$1" | sed -n 's/^generation //p'; }

prepare_base_files() {
    if ! id okproxy >/dev/null 2>&1; then
        run useradd --system --no-create-home --shell /usr/sbin/nologin okproxy
    fi
    run install -d -m 755 "$DATA"
    run install -d -m 700 -o okproxy -g okproxy "$DATA/acme"
    [ -n "$RELEASE" ] || add_release
    install_identity
}

install_identity() {
    local text
    [ -f new.okproxy ] || return 0
    if cmp -s new.okproxy "$IDENTITY"; then
        say "The server identity is unchanged."
        return 0
    fi
    text=$(okp ca inspect new.okproxy) || die "cannot inspect the server identity (see error above)"
    grep -Eq '^ *role +server$' <<<"$text" || die "this is not a server identity"
    ! grep -q EXPIRED <<<"$text" || die "the server identity has expired"
    NEW_IDENTITY=$IDENTITY.new
    run install -m 600 -o okproxy -g okproxy new.okproxy "$NEW_IDENTITY"
    say "New server identity"
}

# stage_fresh_registry validates and stages the initial registry for fresh
# install; keep moves it into REGISTRY only after the server starts healthy.
stage_fresh_registry() {
    local new
    [ -f new-registry.json ] || die "REGISTRY is not set"
    new=$(generation new-registry.json) || die "cannot inspect the registry (see error above)"
    [ -n "$new" ] || die "this is not a registry"
    NEW_REGISTRY=$REGISTRY.new
    run install -m 644 new-registry.json "$NEW_REGISTRY"
    run sync "$NEW_REGISTRY"
    say "Registry generation $new (fresh install)"
}

# install_registry never goes back to an older list: that would undo revocations.
install_registry() {
    local new old=0
    [ -f new-registry.json ] || return 0
    if cmp -s new-registry.json "$REGISTRY"; then
        say "The registry is unchanged."
        return 0
    fi
    new=$(generation new-registry.json) || die "cannot inspect the registry (see error above)"
    [ -n "$new" ] || die "this is not a registry"
    if [ -f "$REGISTRY" ]; then old=$(generation "$REGISTRY") || die "cannot inspect the installed registry (see error above)"; fi
    [ "$new" -gt "$old" ] || die "the server has registry generation $old, this file has $new"
    run install -m 644 new-registry.json "$REGISTRY.new"
    run sync "$REGISTRY.new"
    run mv -f "$REGISTRY.new" "$REGISTRY"
    run sync "$DATA"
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

ensure_fresh_host() {
    local existing=''
    ! has_unit "$UNIT" && ! is_active "$UNIT" && [ ! -f "$UNIT_DIR/$UNIT.service" ] || existing="$existing unit:$UNIT"
    [ ! -e "$BASE/current" ] || existing="$existing release:$BASE/current"
    [ ! -e "$IDENTITY" ] || existing="$existing identity:$IDENTITY"
    [ ! -e "$REGISTRY" ] || existing="$existing registry:$REGISTRY"
    ! has_unit "$NODE" && ! is_active "$NODE" || existing="$existing legacy-unit:$NODE"
    [ ! -e "$ROOT/var/lib/okproxy/current" ] || existing="$existing legacy-dir:/var/lib/okproxy/current"
    ! is_active "$CADDY" || existing="$existing active-unit:$CADDY"
    [ -z "$existing" ] || die "host is not fresh (found:$existing); refusing to overwrite an existing install"
}

do_fresh() {
    local new_gen=''
    check_settings
    [ -z "$LEGACY_DIR_RAW" ] && [ -z "$FORWARD_CLIENT_IP" ] && [ -z "$CADDY_DATA_RAW" ] && [ -z "$CADDYFILE_RAW" ] ||
        die "fresh does not allow legacy or Caddy settings"
    [ "$ACCEPT_TOS" = yes ] ||
        die "set ACCEPT_TOS=yes if you agree to the terms of the ACME certificate authority"
    ensure_fresh_host
    prepare_base_files
    [ -n "$NEW_IDENTITY" ] || die "SERVER_IDENTITY is not set"
    stage_fresh_registry
    if [ -z "${DRY_RUN:-}" ]; then new_gen=$(generation "$NEW_REGISTRY") || die "cannot inspect the staged registry (see error above)"; fi
    open_ports 80 443 9443
    try edge "" "$UNIT"
    if [ -z "${DRY_RUN:-}" ]; then
        say "Waiting for the server to become healthy (up to 20 s)"
        "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --registry-generation "$new_gen" --wait 20s ||
            die "the server did not become healthy with registry generation $new_gen"
        "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --wait 10s >/dev/null ||
            die "the server is not healthy"
    fi
    keep
    if [ -n "${DRY_RUN:-}" ]; then
        say "Dry run complete: no changes were made. Without --dry-run, the Go edge server would be installed on ports 80, 443 and 9443."
    else
        say "The Go edge server is live on ports 80, 443 and 9443 (bootstrap ready; connect clients next)."
    fi
}

do_install() {
    check_settings
    require_stage "none side" "It is live already: use update."
    if [ -d "$LEGACY_DIR" ]; then check_legacy_files; fi
    prepare_base_files
    install_registry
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
    local stage current_status='' bootstrap=''
    check_settings
    stage=$(stage_now)
    require_stage "legacy proxy edge" "Run fresh (or install)."
    RELEASE=$(current_release)
    if [ -z "$LIVE_DOMAINS" ] && [ -z "$EXPECT_SESSIONS" ]; then
        current_status=$("$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" 2>/dev/null || true)
        if grep -q '^session ' <<<"$current_status"; then
            die "clients are connected; set LIVE_DOMAINS and EXPECT_SESSIONS before update"
        fi
        bootstrap=yes
        say "No clients connected (bootstrap update): gating on server health."
    else
        before_change "$stage"
        expected_sessions || die "not all EXPECT_SESSIONS are connected now; nothing was changed"
    fi
    RELEASE=''
    if [ "$PREVIOUS" = yes ]; then use_previous_release; fi
    # Never publish a registry during binary/identity updates (M2).
    prepare_base_files
    try "$stage" "$UNIT" "$UNIT"
    if [ -n "$bootstrap" ]; then
        if [ -z "${DRY_RUN:-}" ]; then
            "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --wait 20s || die "the updated server is not healthy"
            sleep 5
            "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --wait 10s >/dev/null || die "the updated server did not stay healthy"
        fi
    else
        gate "$stage"
    fi
    keep
}

do_registry() {
    local text='' new
    RELEASE=$(current_release)
    [ -n "$RELEASE" ] || die "run fresh (or install) first"
    [ -f new-registry.json ] || die "REGISTRY is not set"
    install_registry
    is_active "$UNIT" && [ -z "${DRY_RUN:-}" ] || return 0
    new=$(generation "$REGISTRY")
    if text=$("$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" --registry-generation "$new" --wait 20s); then
        say "The server uses generation $new now."
        if grep -q '^legacy unhealthy:' <<<"$text"; then
            say "Warning: unrelated legacy health fault reported while registry generation $new is healthy:"
            grep '^legacy unhealthy:' <<<"$text"
        fi
        return 0
    fi
    printf '%s\n' "$text"
    # Never replace REGISTRY with an older generation (monotonicity).
    die "the server did not confirm registry generation $new; $REGISTRY was kept on disk (reconciliation required; fix by publishing a newer generation)"
}

do_end_legacy() {
    local text
    check_settings
    require_stage legacy ""
    RELEASE=$(current_release)
    text=$(expected_sessions) || die "not all EXPECT_SESSIONS are connected; nothing was changed"
    if grep '^session legacy:' <<<"$text"; then
        die "the old clients above are still connected and would be cut off"
    fi
    before_change proxy
    try proxy "$UNIT" "$UNIT"
    gate proxy
    keep
    say "Old Node clients are not accepted any more. The way back: rollback"
}

do_edge() {
    local old=$UNIT other imported usable domain
    check_settings
    require_stage proxy "End the legacy mode first."
    [ "$ACCEPT_TOS" = yes ] || die "set ACCEPT_TOS=yes if you agree to the terms of the certificate authority"
    RELEASE=$(current_release)
    before_change proxy
    if is_active "$CADDY"; then
        command -v runuser >/dev/null || die "runuser is not installed on the server"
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
        usable=$(sed -n 's/^Usable [0-9][0-9]* certificate(s): //p' <<<"$imported")
        [ -n "$usable" ] || usable=$imported
        for domain in $LIVE_DOMAINS; do
            [ -n "${DRY_RUN:-}" ] || contains "$usable" "$domain" ||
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
    local unit code
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        sleep 2
        for unit in $NEW; do is_active "$unit" || continue 2; done
        code=$(curl -q --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:8080/ || true)
        [ "$code" = 000 ] || return 0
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
    local unit units="$UNIT"
    RELEASE=$(current_release)
    say "Stage:   $(stage_now)"
    say "Release: ${RELEASE##*/}"
    if has_unit "$NODE" || is_active "$NODE"; then units="$NODE $units"; fi
    if has_unit "$CADDY" || is_active "$CADDY"; then units="$units $CADDY"; fi
    for unit in $units; do
        say "Unit:    $unit $(ctl is-active "$unit" 2>/dev/null || true), at boot $(ctl is-enabled "$unit" 2>/dev/null || true)"
    done
    if [ -n "$RELEASE" ]; then
        "$RELEASE/bin/okproxy" ca inspect "$IDENTITY" | grep -E '^ *expires ' || true
        "$RELEASE/bin/okproxy" status --status-file "$STATUS_FILE" || true
    fi
    last_deployment
}

target_main "$@"
