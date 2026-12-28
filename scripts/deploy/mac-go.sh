#!/bin/bash
# Installs the new app on this Mac and replaces the old one safely. Runs on the
# Mac itself, as the user of the app, with bash 3.2 and without sudo.
# See docs/deploy.md.
set -euo pipefail

usage() {
    cat <<'TEXT'
usage: scripts/deploy/mac-go.sh ACTION [options]

  canary    install the dev app next to the live one, with its own identity
              --identity FILE --url URL [--target HOST:PORT]
  main      replace the live app. A watchdog checks URL for 3 minutes and brings
            the old app back by itself if URL does not work. Also for updates
              --url URL [--identity FILE] [--target HOST:PORT]
              --canary-url URL     must work before: it is the second way in
              --without-canary     if there is none
  restore   bring the old app back from the backup, also days later
  status    show the state and the last switch

  --app PATH   use this app instead of the one in macos/dist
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

http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$1" || true; }

# works CODE: 404 is not enough, the tunnel server says that without a client.
works() { case "$1" in 404) return 1 ;; [234]??) return 0 ;; esac; return 1; }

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

# check_identity FILE BINARY HOST
check_identity() {
    local text
    text=$("$2" ca inspect "$1") || die "the identity file is damaged: $1"
    grep -Eq '^ *role +client$' <<<"$text" || die "this is not a client identity: $1"
    ! grep -q EXPIRED <<<"$text" || die "the identity has expired: $1"
    grep -qxF "$3" <<<"$(grep -E '^ *domains ' <<<"$text" | tr ', ' '\n\n')" ||
        die "the identity does not include $3: $1"
}

url_host() {
    local host=${1#https://}
    [ "$host" != "$1" ] || die "the URL must start with https://: $1"
    host=${host%%/*}
    printf '%s' "${host%%:*}"
}

# write_settings DIR TARGET MULTIPATH PRESERVE_HOST
write_settings() {
    case "$2" in
        '') die "give the local target with --target HOST:PORT" ;;
        *[!A-Za-z0-9.:_\[\]-]*) die "bad target: $2" ;;
    esac
    (umask 077 && cat >"$1/settings.json.tmp") <<JSON
{"target": "$2", "multipath": $3, "preserveHost": $4, "autostart": true}
JSON
    mv -f "$1/settings.json.tmp" "$1/settings.json"
}

load_old_settings() {
    mkdir -p "$WORK"
    defaults export hq.okbrain.okproxy.client "$WORK/preferences.plist" 2>/dev/null &&
        plutil -extract 'OkProxyClient\.settings\.v1' raw -o - "$WORK/preferences.plist" 2>/dev/null |
        base64 --decode >"$WORK/old-settings.json"
}

old_setting() { plutil -extract "$1" raw -o - "$WORK/old-settings.json" 2>/dev/null || true; }
old_switch() { if [ "$(old_setting "$1")" = true ]; then echo true; else echo false; fi; }

# --------------------------------------------------------------------- actions

do_canary() {
    local app="$APPS/OkProxy Client-Dev.app" state=$HOME/.okproxy-dev code='' host
    [ -n "$IDENTITY" ] && [ -n "$URL" ] || die "canary needs --identity and --url"
    host=$(url_host "$URL")
    check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy" "$host"
    [ -z "$(app_processes "$app")" ] || die "the dev app is running: quit it first"
    mkdir -p "$state"
    if [ -d "$app" ] && ! is_go_app "$app"; then
        [ -f "$state/old-dev-app.zip" ] || ditto -c -k --keepParent "$app" "$state/old-dev-app.zip"
    fi
    if [ -z "$TARGET" ] && load_old_settings; then TARGET=$(old_setting target); fi
    write_settings "$state" "$TARGET" false false
    install -m 600 "$IDENTITY" "$state/identity.okproxy"
    rm -rf "${app:?}"
    ditto "$SOURCE" "$app"
    start_app "$app" || die "the dev app does not start"
    say "Waiting for $URL (up to 3 minutes; the first certificate takes a moment)"
    for _ in $(seq 1 36); do
        code=$(http_code "$URL")
        if works "$code"; then
            say "The canary works: $URL answers $code. The live app was not touched."
            return
        fi
        sleep 5
    done
    die "$URL answers $code. The live app was not touched. Look at $state/logs/okproxy.log"
}

do_main() {
    local host baseline check
    [ -n "$URL" ] || die "main needs --url, the public address of this Mac"
    host=$(url_host "$URL")
    [ -d "$APP" ] || die "$APP is not installed"
    [ -w "$APPS" ] || die "you cannot write to $APPS"
    [ ! -f "$PENDING" ] || die "a switch is not finished: see the action status"
    [ -n "$(app_processes "$APP")" ] || die "the live app is not running"

    # Every way back must exist before the first change.
    if [ -n "$CANARY_URL" ]; then
        works "$(http_code "$CANARY_URL")" || die "the canary $CANARY_URL does not work: it is your second way in"
    elif [ -z "$WITHOUT_CANARY" ]; then
        die "give --canary-url, or --without-canary if there is no second way in"
    fi
    baseline=$(http_code "$URL")
    works "$baseline" || die "$URL answers $baseline now. Choose a path of it that works, so that the watchdog can compare"

    mkdir -p "$WORK"
    if is_go_app "$APP"; then
        [ -n "$IDENTITY" ] || [ -f "$STATE/identity.okproxy" ] || die "main needs --identity"
        [ -z "$TARGET" ] || die "this is an update: change the target in the app"
    else
        [ -n "$IDENTITY" ] || die "main needs --identity"
        load_old_settings || die "cannot read the settings of the old app"
        [ "$(old_switch startClientAutomatically)" = true ] ||
            die "switch on 'Start Client Automatically' in the old app: without it the way back does not work"
        # This backup stays until you delete it. Prove that it can be unpacked.
        rm -rf "${BACKUP:?}.tmp" "${WORK:?}/check"
        ditto -c -k --keepParent "$APP" "$BACKUP.tmp"
        ditto -x -k "$BACKUP.tmp" "$WORK/check"
        check=0
        diff -r "$APP" "$WORK/check/OkProxy Client.app" >/dev/null || check=1
        rm -rf "${WORK:?}/check"
        [ "$check" = 0 ] || die "the backup of the old app is not complete"
        mv -f "$BACKUP.tmp" "$BACKUP"
        [ -n "$TARGET" ] || TARGET=$(old_setting target)
        write_settings "$WORK" "$TARGET" "$(old_switch multipath)" "$(old_switch preserveHost)"
    fi
    if [ -n "$IDENTITY" ]; then
        check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy" "$host"
        install -m 600 "$IDENTITY" "$WORK/new.okproxy"
    fi
    rm -rf "${NEW:?}"
    ditto "$SOURCE" "$NEW"
    launch_job switch "$baseline"
}

do_restore() {
    [ -f "$BACKUP" ] || die "there is no backup of the old app in $WORK"
    if [ -z "$URL" ]; then URL=$(saved URL) || die "restore needs --url"; fi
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
    if URL=$(saved URL); then say "Address:   $URL answers $(http_code "$URL")"; fi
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
    local code bad=0 limit=12
    say "Watching $URL, which answered $BASELINE before"
    for _ in $(seq 1 36); do
        sleep 5
        code=$(http_code "$URL")
        if [ "$code" = "$BASELINE" ]; then
            [ "$limit" = 3 ] || say "It answers $code again."
            bad=0 limit=3
        else
            bad=$((bad + 1))
            say "It answers $code."
            [ "$bad" -lt "$limit" ] || return 1
        fi
    done
    [ "$bad" = 0 ]
}

# go_back also runs a second time if it was interrupted.
go_back() {
    local code=''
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
        code=$(http_code "$URL")
        if works "$code"; then
            say "The old app is back: $URL answers $code."
            if [ "$MODE" = restore ]; then finish ok; else finish restored; fi
        fi
        sleep 5
    done
    say "MANUAL ACTION NEEDED: the old app is in place, but $URL answers $code."
    finish failed
}

# ------------------------------------------------------------------------ main

ACTION=${1:-}
case "$ACTION" in
    canary | main | restore | status | job) shift ;;
    -h | --help) usage && exit ;;
    *) usage >&2 && exit 2 ;;
esac
IDENTITY='' URL='' TARGET='' CANARY_URL='' WITHOUT_CANARY='' SOURCE=''
while [ $# -gt 0 ]; do
    case "$1" in
        --without-canary) WITHOUT_CANARY=1 && shift && continue ;;
        --identity | --url | --target | --canary-url | --app) ;;
        *) die "unknown option: $1" ;;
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
[ "$(uname -s)" = Darwin ] || die "this script runs on the Mac itself"
[ "$(id -u)" != 0 ] || die "run this as the user of the app, not as root"
umask 022

if [ "$ACTION" = canary ] || [ "$ACTION" = main ]; then
    if [ -z "$SOURCE" ]; then
        SOURCE="$(dirname "$SELF")/../../macos/dist/OkProxy Client.app"
        [ "$ACTION" = main ] || SOURCE="${SOURCE%.app}-Dev.app"
    fi
    is_go_app "$SOURCE" || die "$SOURCE is missing: build it with macos/scripts/build.sh"
    "$SOURCE/Contents/MacOS/okproxy" version >/dev/null || die "the new app does not run on this Mac"
fi
"do_$ACTION"
