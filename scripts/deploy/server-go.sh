#!/usr/bin/env bash
# Installs and operates the Go server. See docs/fresh-install.md and docs/deploy.md.
set -euo pipefail

usage() {
    cat <<'TEXT'
usage: scripts/deploy/server-go.sh ACTION [user@host | --local] [--dry-run]

Primary (new server, native Go --edge on ports 80/443 + 9443):
  fresh        install on a brand-new host (requires explicit user@host or --local,
               ACCEPT_TOS=yes, SERVER_IDENTITY and REGISTRY; refuses existing installs)
  firewall     allow SSH and ports 80, 443, 9443, then turn UFW on
  registry     upload only the registry (monotonic; never downgrades on failure)
  update       new binary and/or server identity (never touches registry).
               With --previous: back to the previous binary
  status       show the state, registry/identity health and last deployment

Legacy in-place migration actions (superseded for new servers; existing Node/Caddy hosts only):
  install      install or renew the side-by-side test instance
  cutover      replace the Node server; returns to it by itself if a check fails
  end-legacy   stop accepting old Node clients
  edge         replace Caddy with the built-in HTTPS
  rollback     one step back: edge -> Caddy, end-legacy -> legacy, cutover -> Node

Settings: .deploy.server-go (see .deploy.server-go.example)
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
    fresh | install | cutover | update | registry | end-legacy | edge | rollback | firewall | status) ;;
    *) usage >&2 && exit 2 ;;
esac
[ -z "$PREVIOUS" ] || [ "$ACTION" = update ] || die "--previous belongs to update"
[ -z "$LOCAL" ] || [ -z "$HOST" ] || die "use a host or --local, not both"

CONFIG=$(resolve_config "${OKPROXY_CONFIG:-.deploy.server-go}" "$CALLER_PWD")
DEPLOY_HOST='' SSH_PORT='' SERVER_IDENTITY='' REGISTRY=~/.okproxy-ca/registry.json DIST=dist
LIVE_DOMAINS='' LIVE_CHECKS='' EXPECT_SESSIONS='' LEGACY_DIR='' FORWARD_CLIENT_IP=''
ACCEPT_TOS='' ACME_CONTACT='' ACME_DIRECTORY='' CADDY_DATA='' CADDYFILE=''
[ -f "$CONFIG" ] || die "$CONFIG is missing: copy .deploy.server-go.example"
load_config "$CONFIG"
# The checks ask https://DOMAIN/PATH, made of these.
no_credentials LIVE_DOMAINS "$LIVE_DOMAINS"
no_credentials LIVE_CHECKS "$LIVE_CHECKS"
SERVER_IDENTITY=$(expand_tilde "$SERVER_IDENTITY")
REGISTRY=$(expand_tilde "$REGISTRY")
DIST=$(expand_tilde "$DIST")

if [ "$ACTION" = fresh ]; then
    [ -n "$LOCAL" ] || [ -n "$HOST" ] ||
        die "fresh requires an explicit target (user@new-host or --local); DEPLOY_HOST is not reused"
    [ -z "$LEGACY_DIR" ] && [ -z "$FORWARD_CLIENT_IP" ] && [ -z "$CADDY_DATA" ] && [ -z "$CADDYFILE" ] ||
        die "fresh does not allow legacy or Caddy settings (LEGACY_DIR, FORWARD_CLIENT_IP, CADDY_DATA, CADDYFILE)"
    [ "$ACCEPT_TOS" = yes ] ||
        die "fresh requires ACCEPT_TOS=yes to confirm ACME CA terms of service"
fi
if [ -z "$LOCAL" ]; then
    HOST=${HOST:-$DEPLOY_HOST}
    check_host
fi

STAGE=$(mktemp -d)
at_exit 'rm -rf "${STAGE:?}"'
stage scripts/deploy/lib-go.sh lib-go.sh
stage scripts/deploy/server-remote-go.sh server-remote-go.sh
stage_settings DRY_RUN PREVIOUS SSH_PORT LIVE_DOMAINS LIVE_CHECKS EXPECT_SESSIONS LEGACY_DIR \
    FORWARD_CLIENT_IP ACCEPT_TOS ACME_CONTACT ACME_DIRECTORY CADDY_DATA CADDYFILE

case "$ACTION" in
    fresh)
        [ -n "$SERVER_IDENTITY" ] && [ -f "$SERVER_IDENTITY" ] ||
            die "fresh requires SERVER_IDENTITY pointing to an existing server .okproxy file"
        [ -n "$REGISTRY" ] && [ -f "$REGISTRY" ] ||
            die "fresh requires REGISTRY pointing to an existing registry.json file"
        machine=$(on_target "uname -m") || die "cannot reach ${HOST:-localhost}"
        stage_binary "$machine"
        stage "$SERVER_IDENTITY" new.okproxy
        stage "$REGISTRY" new-registry.json
        ;;
    install)
        machine=$(on_target "uname -m") || die "cannot reach ${HOST:-localhost}"
        stage_binary "$machine"
        if [ -f "$SERVER_IDENTITY" ]; then
            stage "$SERVER_IDENTITY" new.okproxy
        else
            say "No file SERVER_IDENTITY here: the server keeps its identity."
        fi
        [ ! -f "$REGISTRY" ] || stage "$REGISTRY" new-registry.json
        ;;
    update)
        if [ -z "$PREVIOUS" ]; then
            machine=$(on_target "uname -m") || die "cannot reach ${HOST:-localhost}"
            stage_binary "$machine"
            if [ -f "$SERVER_IDENTITY" ]; then
                stage "$SERVER_IDENTITY" new.okproxy
            else
                say "No file SERVER_IDENTITY here: the server keeps its identity."
            fi
        fi
        ;;
    registry)
        stage "$REGISTRY" new-registry.json
        ;;
esac

run_target server-remote-go.sh "$ACTION" root
