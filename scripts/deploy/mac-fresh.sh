#!/usr/bin/env bash
# Safe, side-by-side fresh installer for OkProxy Go on macOS.
#
# Installs OkProxy Go.app (or OkProxy Go-Dev.app with --dev) into ~/Applications
# with its own bundle ID, process name, menu bar icon, and state directory
# (~/.okproxy-go / ~/.okproxy-go-dev). No sudo required.
#
# Hard isolation guarantees:
# - Never stops, replaces, or touches /Applications/OkProxy Client.app or its processes.
# - Never reads, writes, or modifies ~/.okproxy, ~/.okproxy-dev, or legacy preferences.
# - Never imports old settings, old identities, or old server endpoints.
set -eu

usage() {
    cat <<'TEXT'
usage: scripts/deploy/mac-fresh.sh ACTION [options]

  install    install or update OkProxy Go in ~/Applications (no sudo; old app untouched)
               [--dev] [--app PATH] [--install-dir DIR] [--state-dir DIR]
               [--identity FILE] [--target HOST:PORT] [--domain DOMAIN]...
               [--multipath] [--preserve-host] [--autostart]
               [--overwrite-settings] [--restart] [--no-launch] [--dry-run]

  status     show installed app, running processes, state dir, and local UI health
               [--dev] [--install-dir DIR] [--state-dir DIR]

  uninstall  stop and remove ONLY OkProxy Go (never touches OkProxy Client or ~/.okproxy)
               [--dev] [--install-dir DIR] [--state-dir DIR]
               [--purge-state] [--dry-run]

  -h, --help show this help
TEXT
}

say() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

# --------------------------------------------------------------------- helpers

strip_trailing_slashes() {
    local p=$1
    while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do
        p=${p%/}
    done
    printf '%s' "$p"
}

expand_tilde() {
    case "$1" in
        '~') printf '%s' "$HOME" ;;
        '~/'*) printf '%s' "$HOME/${1#"~/"}" ;;
        *) printf '%s' "$1" ;;
    esac
}

guard_not_legacy_state() {
    local candidate legacy_prod legacy_dev
    candidate=$(strip_trailing_slashes "$1")
    legacy_prod=$(strip_trailing_slashes "$HOME/.okproxy")
    legacy_dev=$(strip_trailing_slashes "$HOME/.okproxy-dev")
    case "$candidate" in
        "$legacy_prod" | "$legacy_prod"/* | "$legacy_dev" | "$legacy_dev"/*)
            die "refusing to use legacy state directory: $1 (fresh install must stay separate from ~/.okproxy and ~/.okproxy-dev)"
            ;;
    esac
}

guard_not_legacy_app() {
    local app_base
    app_base=$(basename "$1")
    case "$app_base" in
        "OkProxy Client.app" | "OkProxy Client-Dev.app")
            die "refusing to touch legacy app bundle: $1"
            ;;
    esac
}

plist_value() {
    local plist=$1 key=$2 pb
    if command -v PlistBuddy >/dev/null 2>&1; then
        pb="PlistBuddy"
    else
        pb="/usr/libexec/PlistBuddy"
    fi
    "$pb" -c "Print :$key" "$plist" 2>/dev/null || true
}

escape_ere() {
    printf '%s' "$1" | sed 's/[][\\.^$*+?(){}|]/\\&/g'
}

fresh_app_processes() {
    local app_re p1 p2
    app_re=$(escape_ere "$1")
    p1=$(pgrep -f "^$app_re/Contents/MacOS/$EXEC_NAME(\$| )" 2>/dev/null || true)
    p2=$(pgrep -f "^$app_re/Contents/MacOS/okproxy(\$| )" 2>/dev/null || true)
    printf '%s\n%s\n' "$p1" "$p2" | grep -E '^[0-9]+$' | sort -u || true
}

stop_fresh_app() {
    local app=$1 app_re shell_pids pids
    app_re=$(escape_ere "$app")
    shell_pids=$(pgrep -f "^$app_re/Contents/MacOS/$EXEC_NAME(\$| )" 2>/dev/null | grep -E '^[0-9]+$' || true)
    if [ -n "$shell_pids" ]; then
        # SIGTERM lets the Swift shell close stdin on okproxy for a clean tunnel shutdown.
        kill -TERM $shell_pids 2>/dev/null || true
    fi
    for _ in $(seq 1 30); do
        pids=$(fresh_app_processes "$app")
        [ -n "$pids" ] || return 0
        sleep 0.5
    done
    pids=$(fresh_app_processes "$app")
    if [ -n "$pids" ]; then
        say "Warning: $APP_NAME did not exit cleanly after 15s; force-stopping its processes."
        kill -KILL $pids 2>/dev/null || true
        sleep 0.5
    fi
    pids=$(fresh_app_processes "$app")
    [ -z "$pids" ] || die "could not stop $APP_NAME (remaining PIDs: $(printf '%s' "$pids" | tr '\n' ' '))"
}

check_target() {
    case "$1" in
        '') die "give the local target with --target HOST:PORT" ;;
        *:*) ;;
        *) die "bad target (expected HOST:PORT): $1" ;;
    esac
    case "$1" in
        *[!A-Za-z0-9.:_\[\]-]*) die "bad target: $1" ;;
    esac
}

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

IDENTITY_NAME=''
IDENTITY_SERVER=''
IDENTITY_DOMAINS=''

check_identity() {
    local file=$1 binary=$2 text
    [ -f "$file" ] || die "identity file not found: $file"
    text=$("$binary" ca inspect "$file") || die "the identity file is damaged: $file"
    grep -Eq '^ *role +client$' <<<"$text" || die "this is not a client identity: $file"
    ! grep -q EXPIRED <<<"$text" || die "the identity has expired: $file"
    IDENTITY_NAME=$(grep -E '^ *name ' <<<"$text" | sed 's/^ *name *//' | head -n 1 || true)
    IDENTITY_SERVER=$(grep -E '^ *server ' <<<"$text" | sed 's/^ *server *//' | head -n 1 || true)
    IDENTITY_DOMAINS=$(grep -E '^ *domains ' <<<"$text" | sed 's/^ *domains *//' | tr ', ' '\n\n' | grep -v '^$' || true)
}

verify_bundle() {
    local bundle=$1 label=$2 plist bid exec_name import_legacy state_name
    [ -d "$bundle" ] || die "$label bundle not found: $bundle (build it first with: macos/scripts/build.sh --$ENV)"
    [ -x "$bundle/Contents/MacOS/$EXEC_NAME" ] || die "$label is missing executable $EXEC_NAME: $bundle"
    [ -x "$bundle/Contents/MacOS/okproxy" ] || die "$label is missing embedded okproxy binary: $bundle"
    plist="$bundle/Contents/Info.plist"
    [ -f "$plist" ] || die "$label is missing Info.plist: $bundle"

    bid=$(plist_value "$plist" CFBundleIdentifier)
    [ "$bid" = "$BUNDLE_ID" ] || die "$label bundle ID is '$bid', expected '$BUNDLE_ID'"
    exec_name=$(plist_value "$plist" CFBundleExecutable)
    [ "$exec_name" = "$EXEC_NAME" ] || die "$label executable is '$exec_name', expected '$EXEC_NAME'"
    import_legacy=$(plist_value "$plist" AppImportLegacy)
    [ "$import_legacy" = "false" ] || die "$label must have AppImportLegacy=false (got '$import_legacy')"
    state_name=$(plist_value "$plist" AppStateDirectoryName)
    case "$state_name" in
        .okproxy | .okproxy-dev | '')
            die "$label has invalid or legacy AppStateDirectoryName: '$state_name'"
            ;;
    esac

    codesign --verify --deep --strict "$bundle" >/dev/null 2>&1 ||
        die "$label failed code signature verification: $bundle"
}

check_writable_install_dir() {
    local dir=$1 parent=$1
    while [ ! -e "$parent" ] && [ "$parent" != "/" ]; do
        parent=$(dirname "$parent")
    done
    [ -d "$parent" ] || die "install directory parent does not exist: $dir"
    [ -w "$parent" ] || die "cannot write to $dir without sudo (use ~/Applications or another writable directory)"
}

write_fresh_settings() {
    local dir=$1 target=$2 multipath=$3 preserve=$4 autostart=$5 domains=$6 d list=''
    if [ -n "$domains" ]; then
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            if [ -n "$list" ]; then list="$list, \"$d\""; else list="\"$d\""; fi
        done <<<"$domains"
        (umask 077 && cat >"$dir/settings.json.tmp") <<JSON
{"target": "$target", "domains": [$list], "multipath": $multipath, "preserveHost": $preserve, "autostart": $autostart}
JSON
    else
        (umask 077 && cat >"$dir/settings.json.tmp") <<JSON
{"target": "$target", "multipath": $multipath, "preserveHost": $preserve, "autostart": $autostart}
JSON
    fi
    mv -f "$dir/settings.json.tmp" "$dir/settings.json"
}

# --------------------------------------------------------------------- actions

do_install() {
    local source_ver existing_pids normalized_domains='' d tmp_list=''
    local wants_settings=0 has_identity_after=0
    local staged old_aside

    guard_not_legacy_state "$STATE_DIR"
    guard_not_legacy_app "$APP"
    verify_bundle "$SOURCE" "source"
    check_writable_install_dir "$INSTALL_DIR"

    source_ver=$("$SOURCE/Contents/MacOS/okproxy" version 2>/dev/null || echo "unknown")

    if [ -n "$TARGET" ] || [ -n "$DOMAINS_RAW" ] || [ "$MULTIPATH" = true ] || [ "$PRESERVE_HOST" = true ] || [ "$AUTOSTART" = true ]; then
        wants_settings=1
    fi

    if [ -n "$IDENTITY" ]; then
        check_identity "$IDENTITY" "$SOURCE/Contents/MacOS/okproxy"
        has_identity_after=1
    elif [ -f "$STATE_DIR/identity.okproxy" ]; then
        has_identity_after=1
    fi

    if [ -n "$DOMAINS_RAW" ]; then
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            d=$(normalize_domain "$d") || die "bad domain: $d"
            if [ -n "$tmp_list" ] && grep -qxF "$d" <<<"$tmp_list"; then
                continue
            fi
            if [ -n "$tmp_list" ]; then tmp_list="$tmp_list"$'\n'"$d"; else tmp_list=$d; fi
        done <<<"$DOMAINS_RAW"
        normalized_domains=$tmp_list
        if [ -n "$IDENTITY" ]; then
            while IFS= read -r d; do
                [ -n "$d" ] || continue
                grep -qxF "$d" <<<"$IDENTITY_DOMAINS" ||
                    die "domain $d is not covered by identity $IDENTITY"
            done <<<"$normalized_domains"
        fi
    fi

    if [ "$wants_settings" = 1 ]; then
        check_target "$TARGET"
        if [ "$AUTOSTART" = true ] && [ "$has_identity_after" = 0 ]; then
            die "--autostart requires --identity (or an existing $STATE_DIR/identity.okproxy)"
        fi
        if [ -f "$STATE_DIR/settings.json" ] && [ -z "$OVERWRITE_SETTINGS" ]; then
            die "$STATE_DIR/settings.json already exists; pass --overwrite-settings to replace it, or omit settings flags to keep it"
        fi
    fi

    existing_pids=$(fresh_app_processes "$APP")
    if [ -n "$existing_pids" ] && [ -z "$RESTART" ]; then
        die "$APP_NAME is already running; quit it from the menu bar or pass --restart"
    fi

    if [ -n "$DRY_RUN" ]; then
        say "Dry run: nothing will be changed."
        say "App:         $SOURCE ($source_ver) -> $APP"
        say "Bundle ID:   $BUNDLE_ID (executable: $EXEC_NAME)"
        say "State dir:   $STATE_DIR (port $DEFAULT_PORT; legacy import: off)"
        say "Isolation:   legacy /Applications/OkProxy Client.app, ~/.okproxy, and legacy prefs will NOT be touched"
        if [ -n "$existing_pids" ]; then
            say "Process:     would stop running $APP_NAME before updating (--restart)"
        fi
        if [ -n "$IDENTITY" ]; then
            say "Identity:    would install $IDENTITY -> $STATE_DIR/identity.okproxy (name=${IDENTITY_NAME:-?}, server=${IDENTITY_SERVER:-?})"
        elif [ -f "$STATE_DIR/identity.okproxy" ]; then
            say "Identity:    keep existing $STATE_DIR/identity.okproxy"
        else
            say "Identity:    none pre-seeded (import your .okproxy file in the OkProxy Go web page)"
        fi
        if [ "$wants_settings" = 1 ]; then
            local dom_desc="all identity domains"
            if [ -n "$normalized_domains" ]; then
                dom_desc=$(printf '%s' "$normalized_domains" | tr '\n' ',' | sed 's/,/, /g')
            fi
            say "Settings:    would write $STATE_DIR/settings.json (target=$TARGET, domains=$dom_desc, multipath=$MULTIPATH, preserveHost=$PRESERVE_HOST, autostart=$AUTOSTART, server=from-identity)"
        elif [ -f "$STATE_DIR/settings.json" ]; then
            say "Settings:    keep existing $STATE_DIR/settings.json"
        else
            say "Settings:    none pre-seeded (configure in the OkProxy Go web page)"
        fi
        if [ -n "$NO_LAUNCH" ]; then
            say "Launch:      skipped (--no-launch)"
        else
            say "Launch:      would open $APP"
        fi
        return 0
    fi

    if [ -n "$existing_pids" ]; then
        say "Stopping running $APP_NAME..."
        stop_fresh_app "$APP"
    fi

    mkdir -p "$INSTALL_DIR"
    (umask 077 && mkdir -p "$STATE_DIR")
    chmod 0700 "$STATE_DIR"

    if [ -n "$IDENTITY" ]; then
        install -m 600 "$IDENTITY" "$STATE_DIR/identity.okproxy"
    fi

    if [ "$wants_settings" = 1 ]; then
        write_fresh_settings "$STATE_DIR" "$TARGET" "$MULTIPATH" "$PRESERVE_HOST" "$AUTOSTART" "$normalized_domains"
    fi

    staged="$INSTALL_DIR/.$APP_NAME.app.new.$$"
    old_aside="$INSTALL_DIR/.$APP_NAME.app.old.$$"
    rm -rf "${staged:?}" "${old_aside:?}"
    cp -pR "$SOURCE" "$staged"

    if [ -d "$APP" ]; then
        mv "$APP" "$old_aside"
    fi
    if ! mv "$staged" "$APP"; then
        if [ -d "$old_aside" ]; then
            mv "$old_aside" "$APP" || true
        fi
        rm -rf "${staged:?}" || true
        die "failed to move staged app into $APP"
    fi
    rm -rf "${old_aside:?}" || say "Warning: could not clean up $old_aside"

    codesign --verify --deep --strict "$APP" >/dev/null 2>&1 ||
        die "installed bundle failed code signature verification: $APP"

    say "Installed $APP ($source_ver)"
    say "State dir: $STATE_DIR (legacy ~/.okproxy untouched)"

    if [ -z "$NO_LAUNCH" ]; then
        if [ "$STATE_DIR" != "$DEFAULT_STATE" ]; then
            open -n "$APP" --args --state-dir "$STATE_DIR"
        else
            open "$APP"
        fi
        say "Launched $APP"
    fi
}

do_status() {
    local pids ver ui_code=''
    guard_not_legacy_state "$STATE_DIR"
    guard_not_legacy_app "$APP"

    say "App path:    $APP"
    if [ -d "$APP" ] && [ -x "$APP/Contents/MacOS/okproxy" ]; then
        ver=$("$APP/Contents/MacOS/okproxy" version 2>/dev/null || echo "unknown")
        say "Installed:   yes ($ver, bundle ID $(plist_value "$APP/Contents/Info.plist" CFBundleIdentifier))"
    else
        say "Installed:   no"
    fi

    pids=$(fresh_app_processes "$APP")
    if [ -n "$pids" ]; then
        say "Running:     yes (PIDs: $(printf '%s' "$pids" | tr '\n' ' ' | sed 's/ *$//'))"
    else
        say "Running:     no"
    fi

    say "State dir:   $STATE_DIR"
    if [ -f "$STATE_DIR/identity.okproxy" ]; then
        if [ -x "$APP/Contents/MacOS/okproxy" ] && check_identity "$STATE_DIR/identity.okproxy" "$APP/Contents/MacOS/okproxy" 2>/dev/null; then
            say "Identity:    present (name=${IDENTITY_NAME:-?}, server=${IDENTITY_SERVER:-?})"
        else
            say "Identity:    present"
        fi
    else
        say "Identity:    not imported yet"
    fi

    if [ -f "$STATE_DIR/settings.json" ]; then
        say "Settings:    present ($STATE_DIR/settings.json)"
    else
        say "Settings:    not configured yet"
    fi

    ui_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$DEFAULT_PORT/" 2>/dev/null || true)
    if [ -n "$ui_code" ] && [ "$ui_code" != "000" ]; then
        say "Local UI:    http://127.0.0.1:$DEFAULT_PORT/ (HTTP $ui_code)"
    else
        say "Local UI:    http://127.0.0.1:$DEFAULT_PORT/ (not listening)"
    fi
}

do_uninstall() {
    local pids bid
    guard_not_legacy_state "$STATE_DIR"
    guard_not_legacy_app "$APP"

    if [ -d "$APP" ]; then
        bid=$(plist_value "$APP/Contents/Info.plist" CFBundleIdentifier)
        [ "$bid" = "$BUNDLE_ID" ] || die "refusing to remove $APP: bundle ID is '$bid', expected '$BUNDLE_ID'"
    fi

    pids=$(fresh_app_processes "$APP")

    if [ -n "$DRY_RUN" ]; then
        say "Dry run: nothing will be changed."
        if [ -n "$pids" ]; then
            say "Process:     would stop $APP_NAME (PIDs: $(printf '%s' "$pids" | tr '\n' ' ' | sed 's/ *$//'))"
        else
            say "Process:     not running"
        fi
        if [ -d "$APP" ]; then
            say "App:         would remove $APP"
        else
            say "App:         not installed ($APP)"
        fi
        if [ -n "$PURGE_STATE" ]; then
            say "State dir:   would remove $STATE_DIR (--purge-state)"
        else
            say "State dir:   would keep $STATE_DIR (pass --purge-state to remove)"
        fi
        say "Isolation:   legacy /Applications/OkProxy Client.app, ~/.okproxy, and legacy prefs will NOT be touched"
        return 0
    fi

    if [ -n "$pids" ]; then
        say "Stopping $APP_NAME..."
        stop_fresh_app "$APP"
    fi

    if [ -d "$APP" ]; then
        rm -rf "${APP:?}"
        say "Removed $APP"
    else
        say "$APP is not installed."
    fi

    if [ -n "$PURGE_STATE" ]; then
        if [ -d "$STATE_DIR" ]; then
            rm -rf "${STATE_DIR:?}"
            say "Removed $STATE_DIR"
        else
            say "$STATE_DIR does not exist."
        fi
    else
        say "Kept state dir $STATE_DIR (pass --purge-state to remove)."
    fi
}

# ------------------------------------------------------------------------ main

ACTION=${1:-}
[ $# -gt 0 ] && shift || true
case "$ACTION" in
    install | status | uninstall) ;;
    -h | --help) usage && exit 0 ;;
    *) usage >&2 && exit 2 ;;
esac

ENV="prod"
SOURCE=""
INSTALL_DIR="${OKPROXY_FRESH_APPS_DIR:-$HOME/Applications}"
STATE_DIR=""
IDENTITY=""
TARGET=""
DOMAINS_RAW=""
MULTIPATH=false
PRESERVE_HOST=false
AUTOSTART=false
OVERWRITE_SETTINGS=""
RESTART=""
NO_LAUNCH=""
PURGE_STATE=""
DRY_RUN=""

while [ $# -gt 0 ]; do
    case "$1" in
        --dev) ENV="dev"; shift ;;
        --multipath) MULTIPATH=true; shift ;;
        --preserve-host) PRESERVE_HOST=true; shift ;;
        --autostart) AUTOSTART=true; shift ;;
        --overwrite-settings) OVERWRITE_SETTINGS=1; shift ;;
        --restart) RESTART=1; shift ;;
        --no-launch) NO_LAUNCH=1; shift ;;
        --purge-state) PURGE_STATE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --app | --install-dir | --state-dir | --identity | --target | --domain)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --app) SOURCE=$2 ;;
                --install-dir) INSTALL_DIR=$2 ;;
                --state-dir) STATE_DIR=$2 ;;
                --identity) IDENTITY=$2 ;;
                --target) TARGET=$2 ;;
                --domain)
                    if [ -n "$DOMAINS_RAW" ]; then
                        DOMAINS_RAW="$DOMAINS_RAW"$'\n'"$2"
                    else
                        DOMAINS_RAW=$2
                    fi
                    ;;
            esac
            shift 2
            ;;
        -h | --help) usage && exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ "$(uname -s)" = Darwin ] || die "this script runs on macOS"
[ "$(id -u)" != 0 ] || die "run this as your normal macOS user, not as root / sudo"
umask 022

if [ "$ENV" = "dev" ]; then
    APP_NAME="OkProxy Go-Dev"
    EXEC_NAME="OkProxyGo-Dev"
    BUNDLE_ID="hq.okbrain.okproxy.go.dev"
    DEFAULT_STATE="$HOME/.okproxy-go-dev"
    DEFAULT_PORT="4782"
else
    APP_NAME="OkProxy Go"
    EXEC_NAME="OkProxyGo"
    BUNDLE_ID="hq.okbrain.okproxy.go"
    DEFAULT_STATE="$HOME/.okproxy-go"
    DEFAULT_PORT="4781"
fi

[ -n "$STATE_DIR" ] || STATE_DIR=$DEFAULT_STATE
[ -n "$SOURCE" ] || SOURCE="$REPO_ROOT/macos/dist/$APP_NAME.app"
SOURCE=$(expand_tilde "$SOURCE")
INSTALL_DIR=$(expand_tilde "$INSTALL_DIR")
STATE_DIR=$(expand_tilde "$STATE_DIR")
if [ -n "$IDENTITY" ]; then IDENTITY=$(expand_tilde "$IDENTITY"); fi
INSTALL_DIR=$(strip_trailing_slashes "$INSTALL_DIR")
STATE_DIR=$(strip_trailing_slashes "$STATE_DIR")
APP="$INSTALL_DIR/$APP_NAME.app"

case "$ACTION" in
    install)   do_install ;;
    status)    do_status ;;
    uninstall) do_uninstall ;;
esac
