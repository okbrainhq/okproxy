#!/usr/bin/env bash
# Installs and operates the Go client on a Linux machine. See docs/fresh-install.md and docs/deploy.md.
set -euo pipefail

usage() {
    cat <<'TEXT'
usage: scripts/deploy/client-go.sh ACTION [user@host | --local] [--dry-run]

  install     install the client and start it; requires a fresh IDENTITY file.
              Replaces OLD_UNIT only if that is set; rolls back if checks fail
  update      new binary and/or renewed identity, with the same check.
              With --previous: back to the previous binary
  uninstall   remove the client; starts OLD_UNIT again if that is set
  status      show the state and the last deployment

Settings: .deploy.client-go (see .deploy.client-go.example)
TEXT
}

CALLER_PWD=$PWD
cd "$(dirname "$0")/../.."
. scripts/deploy/lib-go.sh

ACTION='' HOST='' DRY_RUN='' PREVIOUS='' LOCAL=''
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --previous) PREVIOUS=yes ;;
        --local) LOCAL=1 ;;
        -h | --help) usage && exit ;;
        -*) die "unknown option: $arg" ;;
        *)
            if [ -z "$ACTION" ]; then ACTION=$arg; elif [ -z "$HOST" ]; then HOST=$arg; else die "too many arguments: $arg"; fi
            ;;
    esac
done
case "$ACTION" in
    install | update | uninstall | status) ;;
    *) usage >&2 && exit 2 ;;
esac
[ -z "$PREVIOUS" ] || [ "$ACTION" = update ] || die "--previous belongs to update"
[ -z "$LOCAL" ] || [ -z "$HOST" ] || die "use a host or --local, not both"

CONFIG=$(resolve_config "${OKPROXY_CONFIG:-.deploy.client-go}" "$CALLER_PWD")
DEPLOY_HOST='' SSH_PORT='' DIST=dist CLIENT_NAME='' IDENTITY='' TARGET='' SCOPE=system
OLD_UNIT='' CHECK_URL='' CHECK_STATUS='' MULTIPATH='' PRESERVE_HOST='' PARALLEL_SOCKETS=1
[ -f "$CONFIG" ] || die "$CONFIG is missing: copy .deploy.client-go.example"
load_config "$CONFIG"
[ -z "$CHECK_URL" ] || check_url CHECK_URL "$CHECK_URL"
IDENTITY=$(expand_tilde "$IDENTITY")
DIST=$(expand_tilde "$DIST")

# These become unit and file names.
for name in CLIENT_NAME OLD_UNIT; do
    case "${!name}" in
        -* | .* | *[!A-Za-z0-9._-]*) die "$name may only have letters, digits, dot, dash and underscore" ;;
    esac
done
[ -n "$CLIENT_NAME" ] || die "CLIENT_NAME is not set in $CONFIG"
[ -n "$TARGET" ] || die "TARGET is not set in $CONFIG"
case "$SCOPE" in system | user) ;; *) die "SCOPE must be system or user" ;; esac
case "$PARALLEL_SOCKETS" in '' | *[!0-9]*) die "PARALLEL_SOCKETS must be a number" ;; esac
clean_values TARGET CHECK_URL CHECK_STATUS
if [ -n "$CHECK_STATUS" ]; then
    grep -Eq '^[0-9]{3}(,[0-9]{3})*$' <<<"$CHECK_STATUS" ||
        die "CHECK_STATUS must be comma-separated 3-digit HTTP codes (e.g. 200 or 401,403)"
fi
OLD_UNIT=${OLD_UNIT%.service}
if [ -z "$LOCAL" ]; then
    HOST=${HOST:-$DEPLOY_HOST}
    check_host
fi

STAGE=$(mktemp -d)
at_exit 'rm -rf "${STAGE:?}"'
stage scripts/deploy/lib-go.sh lib-go.sh
stage scripts/deploy/client-remote-go.sh client-remote-go.sh
stage_settings DRY_RUN PREVIOUS CLIENT_NAME TARGET SCOPE OLD_UNIT CHECK_URL CHECK_STATUS \
    MULTIPATH PRESERVE_HOST PARALLEL_SOCKETS

if [ "$ACTION" = install ]; then
    [ -n "$IDENTITY" ] && [ -f "$IDENTITY" ] ||
        die "IDENTITY is not set or file not found: ${IDENTITY:-<empty>} (first install requires a fresh .okproxy file)"
    machine=$(on_target "uname -m") || die "cannot reach ${HOST:-localhost}"
    stage_binary "$machine"
    stage "$IDENTITY" new.okproxy
elif [ "$ACTION" = update ] && [ -z "$PREVIOUS" ]; then
    machine=$(on_target "uname -m") || die "cannot reach ${HOST:-localhost}"
    stage_binary "$machine"
    if [ -n "$IDENTITY" ] && [ -f "$IDENTITY" ]; then
        stage "$IDENTITY" new.okproxy
    else
        say "No file IDENTITY here: the client keeps its installed identity."
    fi
fi

if [ "$SCOPE" = system ]; then
    run_target client-remote-go.sh "$ACTION" root
else
    run_target client-remote-go.sh "$ACTION"
fi
