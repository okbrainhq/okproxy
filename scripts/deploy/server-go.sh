#!/usr/bin/env bash
# Installs and operates the Go server. See docs/deploy.md.
set -euo pipefail

usage() {
    cat <<'TEXT'
usage: scripts/deploy/server-go.sh ACTION [user@host] [--dry-run]

  install      install or renew the test instance next to the live server
  cutover      replace the Node server; returns to it by itself if a check fails
  update       new binary, identity and registry; returns to the old ones if a
               check fails. With --previous: back to the previous binary
  registry     upload only the registry
  end-legacy   stop accepting the old Node clients
  edge         replace Caddy with the built-in HTTPS
  rollback     one step back: edge -> Caddy, end-legacy -> legacy, cutover -> Node
  firewall     allow SSH and the okproxy ports, then turn UFW on
  status       show the state and the last deployment

Settings: .deploy.server-go (see .deploy.server-go.example)
TEXT
}

cd "$(dirname "$0")/../.."
. scripts/deploy/lib-go.sh

ACTION='' HOST='' DRY_RUN='' PREVIOUS='' LOCAL=''
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --previous) PREVIOUS=yes ;;
        -h | --help) usage && exit ;;
        -*) die "unknown option: $arg" ;;
        *)
            if [ -z "$ACTION" ]; then ACTION=$arg; elif [ -z "$HOST" ]; then HOST=$arg; else die "too many arguments: $arg"; fi
            ;;
    esac
done
case "$ACTION" in
    install | cutover | update | registry | end-legacy | edge | rollback | firewall | status) ;;
    *) usage >&2 && exit 2 ;;
esac
[ -z "$PREVIOUS" ] || [ "$ACTION" = update ] || die "--previous belongs to update"

CONFIG=${OKPROXY_CONFIG:-.deploy.server-go}
DEPLOY_HOST='' SSH_PORT='' SERVER_IDENTITY='' REGISTRY=~/.okproxy-ca/registry.json DIST=dist
LIVE_DOMAINS='' EXPECT_SESSIONS='' LEGACY_DIR='' FORWARD_CLIENT_IP=''
ACCEPT_TOS='' ACME_CONTACT='' ACME_DIRECTORY='' CADDY_DATA='' CADDYFILE=''
[ -f "$CONFIG" ] || die "$CONFIG is missing: copy .deploy.server-go.example"
# shellcheck source=/dev/null
. "$CONFIG"
HOST=${HOST:-$DEPLOY_HOST}
check_host

STAGE=$(mktemp -d)
at_exit 'rm -rf "${STAGE:?}"'
stage scripts/deploy/lib-go.sh lib-go.sh
stage scripts/deploy/server-remote-go.sh server-remote-go.sh
stage_settings DRY_RUN PREVIOUS SSH_PORT LIVE_DOMAINS EXPECT_SESSIONS LEGACY_DIR \
    FORWARD_CLIENT_IP ACCEPT_TOS ACME_CONTACT ACME_DIRECTORY CADDY_DATA CADDYFILE

if [ "$ACTION" = install ] || { [ "$ACTION" = update ] && [ -z "$PREVIOUS" ]; }; then
    machine=$(on_target "uname -m") || die "cannot reach $HOST"
    stage_binary "$machine"
    if [ -f "$SERVER_IDENTITY" ]; then
        stage "$SERVER_IDENTITY" new.okproxy
    else
        say "No file SERVER_IDENTITY here: the server keeps its identity."
    fi
    [ ! -f "$REGISTRY" ] || stage "$REGISTRY" new-registry.json
fi
if [ "$ACTION" = registry ]; then stage "$REGISTRY" new-registry.json; fi

run_target server-remote-go.sh "$ACTION" root
