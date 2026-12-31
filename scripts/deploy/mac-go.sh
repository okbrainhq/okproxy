#!/bin/bash
# SUPERSEDED: legacy in-place macOS migration script.
# `canary` and `main` are disabled because macos/scripts/build.sh now builds
# the isolated side-by-side OkProxy Go.app (~/.okproxy-go), which is
# incompatible with in-place replacement of /Applications/OkProxy Client.app
# and ~/.okproxy. Use scripts/deploy/mac-fresh.sh (see docs/mac-fresh.md).
# `restore` and `status` remain available only for recovering a pre-existing
# ~/.okproxy/rollback/app.zip backup.
set -euo pipefail

usage() {
    cat <<'TEXT'
SUPERSEDED: use scripts/deploy/mac-fresh.sh (see docs/mac-fresh.md) to install
OkProxy Go side by side in ~/Applications (~/.okproxy-go) without touching
/Applications/OkProxy Client.app or ~/.okproxy.

usage: scripts/deploy/mac-go.sh ACTION [options]

  restore   bring the old app back from an existing ~/.okproxy/rollback/app.zip backup [--dry-run]
  status    show the state of /Applications/OkProxy Client.app and any prior switch

  canary    DISABLED (superseded; incompatible with OkProxy Go.app)
  main      DISABLED (superseded; incompatible with OkProxy Go.app)
TEXT
}

say() { printf '%s\n' "$*"; }
die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
APPS=${OKPROXY_TEST_ROOT:-}/Applications # the variable is for tests only
APP="$APPS/OkProxy Client.app"
NEW="$APPS/.OkProxy Client.new.app"
ASIDE="$APPS/.OkProxy Client.old.app" # exists only while the old app is out of its place
STATE=$HOME/.okproxy
WORK=$STATE/rollback
LOG=$WORK/switch.log
PENDING=$WORK/pending # exists from the first change until the switch is decided
BACKUP=$WORK/app.zip
JOB=hq.okbrain.okproxy.switch
PLIST=$HOME/Library/LaunchAgents/$JOB.plist

# --------------------------------------------------------------------- helpers

# These two are the same as in lib-go.sh. This script has to work without it.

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

# probe_url URL checks that the whole answer arrives and records the HTTP status
# code in PROBE_CODE and what failed in PROBE_ERROR.
#
# The HTTPS of okproxy accepts only post-quantum hybrid key exchange, which the
# curl of macOS may lack. An installed okproxy that has the command `probe` asks
# instead. Without one, PROBE_BLIND is set if a failure may only mean that curl
# is too old.
probe_url() {
    local out program rc=0
    PROBE_ERROR='' PROBE_BLIND=''
    for program in "$APP/Contents/MacOS/okproxy" "$HOME/Applications/OkProxy Go.app/Contents/MacOS/okproxy" \
        "$HOME/Applications/OkProxy Go-Dev.app/Contents/MacOS/okproxy"; do
        [ -x "$program" ] && "$program" probe --help >/dev/null 2>&1 || continue
        out=$("$program" probe --timeout 8s "$1" 2>/dev/null) || PROBE_ERROR="okproxy probe exit $?"
        PROBE_CODE=${out:-000}
        [ -z "$PROBE_ERROR" ]
        return
    done
    out=$(curl --globoff -s -o /dev/null -w '%{http_code}' --max-time 8 "$1") || rc=$?
    if [ "$rc" = 35 ]; then # the TLS handshake failed: ask for a hybrid group by name
        rc=0
        out=$(curl --globoff -s -o /dev/null -w '%{http_code}' --max-time 8 --curves X25519MLKEM768 "$1") || rc=$?
        case "$rc" in 2 | 4 | 59) PROBE_BLIND=yes ;; esac # curl does not know it
    fi
    PROBE_CODE=${out:-000}
    [ "$rc" = 0 ] || PROBE_ERROR="curl exit $rc"
    [ "$rc" = 0 ]
}

probe_desc() {
    if [ -n "$PROBE_BLIND" ]; then
        printf 'nothing that this Mac can read: its curl has no post-quantum key exchange (ML-KEM), which okproxy requires for HTTPS. This does not mean that the website is down; open it in a current browser'
    elif [ -z "$PROBE_ERROR" ]; then
        printf '%s' "$PROBE_CODE"
    else
        printf '%s (%s)' "$PROBE_CODE" "$PROBE_ERROR"
    fi
}

# works CODE: reject 404 (the tunnel server returns it for unknown domains),
# 400, and 5xx/000; allow 2xx, 3xx, and intentional auth answers 401/403.
works() { case "$1" in [23]?? | 401 | 403) return 0 ;; esac; return 1; }

is_go_app() { [ -x "$1/Contents/MacOS/okproxy" ]; }

# app_processes APP prints the app and its helpers.
app_processes() { pgrep -U "$(id -u)" -f "^$1/Contents/MacOS/" || true; }

# old_client prints the Node client of the old app. It ends shortly after it.
old_client() { pgrep -U "$(id -u)" -f "^$STATE/node/bin/node $STATE/repo/apps/client/index.js" || true; }

# stop_app ends the live app. AppleScript could ask for a permission that nobody
# sees, so this uses signals, which both apps handle.
stop_app() {
    local try pids
    for try in $(seq 1 40); do
        pids=$(app_processes "$APP" && old_client)
        [ -n "$pids" ] || return 0
        case "$try" in
            1 | 20) kill -TERM $pids 2>/dev/null || true ;;
            30) kill -KILL $pids 2>/dev/null || true ;;
        esac
        sleep 1
    done
    return 1
}

start_app() {
    local try
    for try in 1 2 3 4 5; do
        ! open -g "$1" || return 0
        sleep 2 # LaunchServices may still be busy with the app that just ended
    done
    return 1
}

# check_identity FILE BINARY HOST validates FILE and sets IDENTITY_DOMAINS
# (newline-separated normalized domains covered by FILE).
check_identity() {
    local text
    text=$("$2" ca inspect "$1") || die "the identity file is damaged: $1"
    grep -Eq '^ *role +client$' <<<"$text" || die "this is not a client identity: $1"
    ! grep -q EXPIRED <<<"$text" || die "the identity has expired: $1"
    IDENTITY_DOMAINS=$(grep -E '^ *domains ' <<<"$text" | sed 's/^ *domains *//' | tr ', ' '\n\n' | grep -v '^$' || true)
    grep -qxF "$3" <<<"$IDENTITY_DOMAINS" ||
        die "the identity does not include $3: $1"
}

url_host() {
    local host=${1#[Hh][Tt][Tt][Pp][Ss]://}
    [ "$host" != "$1" ] || die "the URL must start with https://"
    host=${host%%[/?#]*}
    host=${host%%:*}
    host=$(printf '%s' "$host" | LC_ALL=C tr 'A-Z' 'a-z')
    printf '%s' "${host%.}"
}

check_target() {
    case "$1" in
        '') die "give the local target with --target HOST:PORT" ;;
        *[!A-Za-z0-9.:_\[\]-]*) die "bad target: $1" ;;
    esac
}

# normalize_domain RAW prints the lowercased ASCII DNS name without trailing dot.
normalize_domain() {
    local d=$1
    d=$(printf '%s' "$d" | LC_ALL=C tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -n "$d" ] || return 1
    d=$(printf '%s' "$d" | LC_ALL=C tr 'A-Z' 'a-z')
    d=${d%.}
    [ "${#d}" -le 253 ] || return 1
    printf '%s\n' "$d" | LC_ALL=C grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$' || return 1
    printf '%s' "$d"
}

# parse_old_domains TEXT parses the old app's multiline domainsText into
# OLD_DOMAINS (newline-separated, normalized, deduplicated).
parse_old_domains() {
    local raw=$1 line trimmed d count=0 out=''
    while IFS= read -r line || [ -n "$line" ]; do
        trimmed=$(printf '%s' "$line" | LC_ALL=C tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        [ -n "$trimmed" ] || continue
        d=$(normalize_domain "$trimmed") || die "bad domain in old app settings: $trimmed"
        if [ -n "$out" ] && grep -qxF "$d" <<<"$out"; then
            continue
        fi
        count=$((count + 1))
        [ "$count" -le 32 ] || die "too many domains in old app settings (max 32)"
        if [ -n "$out" ]; then out="$out"$'\n'"$d"; else out=$d; fi
    done <<<"$raw"
    OLD_DOMAINS=$out
}

# validate_old_domains HOST IDENTITY checks that an explicit old domain subset
# is covered by IDENTITY and includes HOST, and warns about unselected domains.
validate_old_domains() {
    local host=$1 id_file=$2 d extra=''
    [ -n "$OLD_DOMAINS" ] || return 0
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        grep -qxF "$d" <<<"$IDENTITY_DOMAINS" ||
            die "the old app selects domain $d, which is not in $id_file"
    done <<<"$OLD_DOMAINS"
    grep -qxF "$host" <<<"$OLD_DOMAINS" ||
        die "the old app selects specific domains and does not include $host"
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        if ! grep -qxF "$d" <<<"$OLD_DOMAINS"; then
            if [ -n "$extra" ]; then extra="$extra, $d"; else extra=$d; fi
        fi
    done <<<"$IDENTITY_DOMAINS"
    if [ -n "$extra" ]; then
        say "Note: keeping the old app's selected domain subset. $id_file also covers $extra; connecting this identity ends legacy handover for all of its domains (unselected domains return 502)."
    fi
}

# write_settings DIR TARGET MULTIPATH PRESERVE_HOST [NEWLINE_DOMAINS]
write_settings() {
    local dir=$1 target=$2 multipath=$3 preserve=$4 domains=${5:-} d list=''
    check_target "$target"
    if [ -n "$domains" ]; then
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            if [ -n "$list" ]; then list="$list, \"$d\""; else list="\"$d\""; fi
        done <<<"$domains"
        (umask 077 && cat >"$dir/settings.json.tmp") <<JSON
{"target": "$target", "domains": [$list], "multipath": $multipath, "preserveHost": $preserve, "autostart": true}
JSON
    else
        (umask 077 && cat >"$dir/settings.json.tmp") <<JSON
{"target": "$target", "multipath": $multipath, "preserveHost": $preserve, "autostart": true}
JSON
    fi
    mv -f "$dir/settings.json.tmp" "$dir/settings.json"
}

json_setting() { plutil -extract "$1" raw -o - "$2" 2>/dev/null || true; }
json_switch() { if [ "$(json_setting "$1" "$2")" = true ]; then echo true; else echo false; fi; }

# read_old_settings loads legacy preferences into OLD_* variables using a temp
# directory so canary and --dry-run do not write to ~/.okproxy/rollback.
read_old_settings() {
    local tmp rc=0
    tmp=$(mktemp -d)
    if defaults export hq.okbrain.okproxy.client "$tmp/preferences.plist" 2>/dev/null &&
        plutil -extract 'OkProxyClient\.settings\.v1' raw -o - "$tmp/preferences.plist" 2>/dev/null |
        base64 --decode >"$tmp/old-settings.json"
    then
        OLD_TARGET=$(json_setting target "$tmp/old-settings.json")
        OLD_MULTIPATH=$(json_switch multipath "$tmp/old-settings.json")
        OLD_PRESERVE_HOST=$(json_switch preserveHost "$tmp/old-settings.json")
        OLD_AUTOSTART=$(json_switch startClientAutomatically "$tmp/old-settings.json")
        OLD_DOMAINS_TEXT=$(json_setting domainsText "$tmp/old-settings.json")
    else
        rc=1
    fi
    rm -rf "${tmp:?}"
    return "$rc"
}

# --------------------------------------------------------------------- actions

do_canary() {
    local app="$APPS/OkProxy Client-Dev.app" state=$HOME/.okproxy-dev host
    [ -n "$IDENTITY" ] && [ -n "$URL" ] || die "canary needs --identity and --url"
    host=$(url_host "$URL")
    check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy" "$host"
    [ -w "$APPS" ] || die "you cannot write to $APPS"
    [ -z "$(app_processes "$app")" ] || die "the dev app is running: quit it first"
    if [ -z "$TARGET" ] && read_old_settings; then TARGET=$OLD_TARGET; fi
    check_target "$TARGET"
    if [ -n "$DRY_RUN" ]; then
        say "Dry run: nothing will be changed."
        if [ -d "$app" ] && ! is_go_app "$app" && [ ! -f "$state/old-dev-app.zip" ]; then
            say "Backup:   would archive $app -> $state/old-dev-app.zip"
        fi
        say "Settings: would write $state/settings.json (target=$TARGET, multipath=false, preserveHost=false, autostart=true)"
        say "Identity: would install $IDENTITY -> $state/identity.okproxy"
        say "App:      would install $SOURCE -> $app, open it, and wait for $URL"
        return 0
    fi
    mkdir -p "$state"
    if [ -d "$app" ] && ! is_go_app "$app"; then
        [ -f "$state/old-dev-app.zip" ] || ditto -c -k --keepParent "$app" "$state/old-dev-app.zip"
    fi
    write_settings "$state" "$TARGET" false false
    install -m 600 "$IDENTITY" "$state/identity.okproxy"
    rm -rf "${app:?}"
    ditto "$SOURCE" "$app"
    start_app "$app" || die "the dev app does not start"
    say "Waiting for $URL (up to 3 minutes; the first certificate takes a moment)"
    for _ in $(seq 1 36); do
        if probe_url "$URL" && works "$PROBE_CODE"; then
            say "The canary works: $URL answers $PROBE_CODE. The live app was not touched."
            return
        fi
        sleep 5
    done
    die "$URL answers $(probe_desc). The live app was not touched. Look at $state/logs/okproxy.log"
}

do_main() {
    local host baseline check go_autostart domains_summary
    [ -n "$URL" ] || die "main needs --url, the public address of this Mac"
    host=$(url_host "$URL")
    [ -d "$APP" ] || die "$APP is not installed"
    [ -w "$APPS" ] || die "you cannot write to $APPS"
    [ ! -f "$PENDING" ] || die "a switch is not finished: see the action status"
    [ -n "$(app_processes "$APP")" ] || die "the live app is not running"

    # Every way back must exist before the first change.
    if [ -n "$CANARY_URL" ]; then
        probe_url "$CANARY_URL" && works "$PROBE_CODE" ||
            die "the canary $CANARY_URL does not work ($(probe_desc)): it is your second way in"
    elif [ -z "$WITHOUT_CANARY" ]; then
        die "give --canary-url, or --without-canary if there is no second way in"
    fi
    probe_url "$URL" && works "$PROBE_CODE" ||
        die "$URL answers $(probe_desc) now. Choose a path of it that works, so that the watchdog can compare"
    baseline=$PROBE_CODE

    OLD_DOMAINS=''
    if is_go_app "$APP"; then
        [ -n "$IDENTITY" ] || [ -f "$STATE/identity.okproxy" ] || die "main needs --identity"
        [ -z "$TARGET" ] || die "this is an update: change the target in the app"
        [ -f "$STATE/settings.json" ] ||
            die "cannot read $STATE/settings.json: switch on 'Start Automatically' in the app first"
        go_autostart=$(json_setting autostart "$STATE/settings.json")
        [ "$go_autostart" = true ] ||
            die "switch on 'Start Automatically' in the app: without it the new or restored app will not reconnect"
        if [ -n "$IDENTITY" ]; then
            check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy" "$host"
        fi
        if [ -n "$DRY_RUN" ]; then
            say "Dry run: nothing will be changed."
            say "Mode:     update existing Go app ($APP)"
            say "Baseline: $URL answers $baseline"
            say "Settings: keep $STATE/settings.json (autostart is on)"
            if [ -n "$IDENTITY" ]; then
                say "Identity: would install $IDENTITY -> $STATE/identity.okproxy"
            else
                say "Identity: keep $STATE/identity.okproxy"
            fi
            say "Watchdog: would stage $SOURCE at $NEW, swap $APP via launchd $JOB (gui/$(id -u)), and watch $URL for 3 minutes"
            return 0
        fi
        mkdir -p "$WORK"
    else
        [ -n "$IDENTITY" ] || die "main needs --identity"
        check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy" "$host"
        read_old_settings || die "cannot read the settings of the old app"
        [ "$OLD_AUTOSTART" = true ] ||
            die "switch on 'Start Client Automatically' in the old app: without it the way back does not work"
        [ -n "$TARGET" ] || TARGET=$OLD_TARGET
        check_target "$TARGET"
        parse_old_domains "$OLD_DOMAINS_TEXT"
        validate_old_domains "$host" "$IDENTITY"
        if [ -n "$DRY_RUN" ]; then
            if [ -n "$OLD_DOMAINS" ]; then
                domains_summary=$(printf '%s' "$OLD_DOMAINS" | tr '\n' ',' | sed 's/,/, /g')
            else
                domains_summary="all identity domains"
            fi
            say "Dry run: nothing will be changed."
            say "Mode:     migrate old app ($APP) -> Go app"
            say "Baseline: $URL answers $baseline"
            say "Backup:   would archive $APP -> $BACKUP and verify it"
            say "Settings: would write $STATE/settings.json (target=$TARGET, domains=$domains_summary, multipath=$OLD_MULTIPATH, preserveHost=$OLD_PRESERVE_HOST, autostart=true)"
            say "Identity: would install $IDENTITY -> $STATE/identity.okproxy"
            say "Watchdog: would stage $SOURCE at $NEW, swap $APP via launchd $JOB (gui/$(id -u)), and watch $URL for 3 minutes"
            return 0
        fi
        mkdir -p "$WORK"
        # This backup stays until you delete it. Prove that it can be unpacked.
        rm -rf "${BACKUP:?}.tmp" "${WORK:?}/check"
        ditto -c -k --keepParent "$APP" "$BACKUP.tmp"
        ditto -x -k "$BACKUP.tmp" "$WORK/check"
        check=0
        diff -r "$APP" "$WORK/check/OkProxy Client.app" >/dev/null || check=1
        rm -rf "${WORK:?}/check"
        [ "$check" = 0 ] || die "the backup of the old app is not complete"
        mv -f "$BACKUP.tmp" "$BACKUP"
        write_settings "$WORK" "$TARGET" "$OLD_MULTIPATH" "$OLD_PRESERVE_HOST" "$OLD_DOMAINS"
    fi
    if [ -n "$IDENTITY" ]; then
        install -m 600 "$IDENTITY" "$WORK/new.okproxy"
    fi
    rm -rf "${NEW:?}"
    ditto "$SOURCE" "$NEW"
    launch_job switch "$baseline"
}

do_restore() {
    [ -f "$BACKUP" ] || die "there is no backup of the old app in $WORK"
    [ -w "$APPS" ] || die "you cannot write to $APPS"
    if [ -z "$URL" ]; then URL=$(saved URL) || die "restore needs --url"; fi
    check_url "the address (--url, or the saved one)" "$URL"
    url_host "$URL" >/dev/null
    if [ -n "$DRY_RUN" ]; then
        say "Dry run: nothing will be changed."
        say "Backup:   $BACKUP"
        say "Watchdog: would stop $APP, unpack $BACKUP -> $APP via launchd $JOB (gui/$(id -u)), launch it, and verify $URL"
        return 0
    fi
    launch_job restore ''
}

saved() { [ -f "$WORK/job" ] && (. "$WORK/job" && printf '%s' "${!1}"); }

# launch_job MODE BASELINE hands over to launchd. The job survives the loss of
# this session, and launchd starts it again if it dies or the Mac restarts; it
# then finds PENDING and goes back.
launch_job() {
    local domain
    domain=gui/$(id -u)
    [ "$SELF" = "$WORK/mac-go.sh" ] || cp "$SELF" "$WORK/mac-go.sh" # restore works without the checkout
    printf 'MODE=%q\nURL=%q\nBASELINE=%q\n' "$1" "$URL" "$2" >"$WORK/job"
    : >"$LOG"
    mkdir -p "$(dirname "$PLIST")"
    cat >"$PLIST" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$JOB</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string>
    <string>-c</string>
    <string>exec /bin/bash "\$HOME/.okproxy/rollback/mac-go.sh" job</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
</dict></plist>
XML
    launchctl bootout "$domain/$JOB" 2>/dev/null || true
    if ! launchctl bootstrap "$domain" "$PLIST"; then
        rm -rf "${PLIST:?}" "${NEW:?}" "${WORK:?}/new.okproxy" "${WORK:?}/settings.json"
        die "the watchdog does not start (are you logged in on the screen of this Mac?). Nothing was changed"
    fi
    say "The watchdog runs on its own now. If this connection drops, look later with: $0 status"
    follow_log
}

follow_log() {
    local lines=0 text
    for _ in $(seq 1 1800); do
        text=$(tail -n "+$((lines + 1))" "$LOG")
        if [ -n "$text" ]; then
            printf '%s\n' "$text"
            lines=$((lines + $(printf '%s\n' "$text" | wc -l)))
        fi
        case ${text##*$'\n'} in # of the text that was shown
            "RESULT: ok") return 0 ;;
            RESULT:*) return 1 ;;
        esac
        sleep 1
    done
    die "the watchdog did not finish: see the action status"
}

do_status() {
    if is_go_app "$APP"; then say "Installed: the new app"; else say "Installed: the old app"; fi
    if [ -n "$(app_processes "$APP")" ]; then say "Running:   yes"; else say "Running:   no"; fi
    if URL=$(saved URL); then
        if (check_url "the saved address" "$URL"); then
            probe_url "$URL" || true
            say "Address:   $URL answers $(probe_desc)"
        fi
    fi
    [ ! -f "$PENDING" ] || say "A switch is running or was interrupted."
    if [ -f "$LOG" ]; then say "Last switch:" && tail -n 15 "$LOG" | sed 's/^/  /'; fi
}

# ---------------------------------------------------------------- the watchdog

do_job() {
    exec >>"$LOG" 2>&1
    . "$WORK/job"
    say "$(date '+%Y-%m-%d %H:%M:%S') $MODE"
    if [ -f "$PENDING" ]; then
        say "The switch was interrupted."
        go_back
    elif [ "$MODE" = restore ]; then
        : >"$PENDING"
        go_back
    else
        : >"$PENDING"
        if switch_app; then
            rm -rf "${ASIDE:?}" || say "Warning: could not remove $ASIDE"
            finish ok
        fi
        go_back
    fi
}

finish() {
    rm -f "${PLIST:?}" "${PENDING:?}" "${WORK:?}/new.okproxy" "${WORK:?}/settings.json" "${WORK:?}/identity.before"
    say "RESULT: $1"
    exit 0 # launchd does not start the job again
}

switch_app() {
    # Swap the apps first: macOS may refuse it, and then nothing was stopped yet.
    mv "$APP" "$ASIDE" && mv "$NEW" "$APP" || { say "macOS does not let me replace the app." && return 1; }
    if [ -f "$WORK/new.okproxy" ]; then
        if [ -f "$STATE/identity.okproxy" ]; then cp -p "$STATE/identity.okproxy" "$WORK/identity.before" || return 1; fi
        cp -p "$WORK/new.okproxy" "$STATE/identity.okproxy" || return 1
    fi
    if [ -f "$WORK/settings.json" ]; then cp -p "$WORK/settings.json" "$STATE/settings.json" || return 1; fi
    say "Stopping the old app"
    stop_app || { say "It does not stop." && return 1; }
    say "Starting the new app"
    start_app "$APP" || { say "It does not start." && return 1; }
    watch_address
}

# watch_address looks for 3 minutes. The first connection may take a while;
# after that, three failures in a row are enough.
watch_address() {
    local bad=0 limit=12
    say "Watching $URL, which answered $BASELINE before"
    for _ in $(seq 1 36); do
        sleep 5
        if probe_url "$URL" && [ "$PROBE_CODE" = "$BASELINE" ]; then
            [ "$limit" = 3 ] || say "It answers $PROBE_CODE again."
            bad=0 limit=3
        else
            bad=$((bad + 1))
            say "It answers $(probe_desc)."
            [ "$bad" -lt "$limit" ] || return 1
        fi
    done
    [ "$bad" = 0 ]
}

# go_back also runs a second time if it was interrupted.
go_back() {
    say "Going back to the old app"
    if [ -d "$APP" ] && { [ -d "$ASIDE" ] || [ "$MODE" = restore ]; }; then
        # The server refuses the old client while the new one is connected.
        stop_app || say "Warning: the app does not stop."
        if [ -d "$ASIDE" ]; then
            rm -rf "${APP:?}"
        else
            rm -rf "${NEW:?}.d"
            ditto -x -k "$BACKUP" "$NEW.d" || {
                say "The backup cannot be unpacked."
                start_app "$APP" || true
                finish failed
            }
            rm -rf "${APP:?}"
            mv "$NEW.d/OkProxy Client.app" "$APP"
            rm -rf "${NEW:?}.d"
        fi
    fi
    if [ -d "$ASIDE" ]; then mv "$ASIDE" "$APP"; fi
    if [ -f "$WORK/identity.before" ]; then cp -p "$WORK/identity.before" "$STATE/identity.okproxy"; fi
    rm -rf "${NEW:?}" || say "Warning: could not remove $NEW"
    start_app "$APP" || say "Warning: the old app does not start."
    for _ in $(seq 1 24); do
        if probe_url "$URL" && works "$PROBE_CODE"; then
            say "The old app is back: $URL answers $PROBE_CODE."
            if [ "$MODE" = restore ]; then finish ok; else finish restored; fi
        fi
        sleep 5
    done
    say "MANUAL ACTION NEEDED: the old app is in place, but $URL answers $(probe_desc)."
    finish failed
}

# ------------------------------------------------------------------------ main

ACTION=${1:-}
case "$ACTION" in
    canary | main | restore | status | job) shift ;;
    -h | --help) usage && exit ;;
    *) usage >&2 && exit 2 ;;
esac
IDENTITY='' URL='' TARGET='' CANARY_URL='' WITHOUT_CANARY='' SOURCE='' DRY_RUN=''
PROBE_CODE='' PROBE_ERROR='' PROBE_BLIND='' IDENTITY_DOMAINS=''
OLD_TARGET='' OLD_MULTIPATH=false OLD_PRESERVE_HOST=false OLD_AUTOSTART=false OLD_DOMAINS_TEXT='' OLD_DOMAINS=''
while [ $# -gt 0 ]; do
    case "$1" in
        --without-canary) WITHOUT_CANARY=1 && shift && continue ;;
        --dry-run) DRY_RUN=1 && shift && continue ;;
        --identity | --url | --target | --canary-url | --app) ;;
        --*) die "unknown option: ${1%%=*}" ;; # the value may be a URL
        *) die "unexpected argument" ;;
    esac
    [ $# -ge 2 ] || die "$1 needs a value"
    case "$1" in
        --identity) IDENTITY=$2 ;;
        --url) URL=$2 ;;
        --target) TARGET=$2 ;;
        --canary-url) CANARY_URL=$2 ;;
        --app) SOURCE=$2 ;;
    esac
    shift 2
done
[ -z "$URL" ] || check_url --url "$URL"
[ -z "$CANARY_URL" ] || check_url --canary-url "$CANARY_URL"
[ -z "$DRY_RUN" ] || [ "$ACTION" != job ] || die "--dry-run cannot be used with job"
[ "$(uname -s)" = Darwin ] || die "this script runs on the Mac itself"
[ "$(id -u)" != 0 ] || die "run this as the user of the app, not as root"
umask 022

if [ "$ACTION" = canary ] || [ "$ACTION" = main ]; then
    die "scripts/deploy/mac-go.sh $ACTION is superseded and incompatible with OkProxy Go.app (~/.okproxy-go). Use scripts/deploy/mac-fresh.sh (see docs/mac-fresh.md) instead."
fi
"do_$ACTION"
