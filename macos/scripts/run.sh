#!/usr/bin/env bash
set -euo pipefail

MACOS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ENV="dev"
REBUILD=0
FOREGROUND=0
USE_FAKE=0
EXTRA_ARGS=()

while (($# > 0)); do
  case "$1" in
    --prod) ENV="prod" ;;
    --dev)  ENV="dev" ;;
    --build) REBUILD=1 ;;
    --foreground) FOREGROUND=1 ;;
    --fake-backend) USE_FAKE=1 ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_ARGS+=("$1")
      ;;
  esac
  shift
done

if [[ "$ENV" == "prod" ]]; then
  if ((USE_FAKE == 1)); then
    echo "--fake-backend is only allowed with --dev" >&2
    exit 2
  fi
  APP_NAME="OkProxy Client"
  EXECUTABLE_NAME="OkProxyClient"
else
  APP_NAME="OkProxy Client-Dev"
  EXECUTABLE_NAME="OkProxyClient-Dev"
fi

APP_BUNDLE="$MACOS_DIR/dist/$APP_NAME.app"
APP_BINARY="$APP_BUNDLE/Contents/MacOS/$EXECUTABLE_NAME"

# Never kill or touch an already running instance.
if /usr/bin/pgrep -x "$EXECUTABLE_NAME" >/dev/null 2>&1; then
  echo "$APP_NAME ($EXECUTABLE_NAME) is already running. Quit it from the menu bar first." >&2
  exit 1
fi

if ((REBUILD == 1)) || [[ ! -d "$APP_BUNDLE" ]]; then
  "$MACOS_DIR/scripts/build.sh" "--$ENV"
fi

if ((USE_FAKE == 1)); then
  EXTRA_ARGS=(--backend "$MACOS_DIR/scripts/fake_backend.py" "${EXTRA_ARGS[@]}")
fi

if ((FOREGROUND == 1)); then
  exec "$APP_BINARY" "${EXTRA_ARGS[@]}"
fi

if ((${#EXTRA_ARGS[@]} > 0)); then
  /usr/bin/open -n "$APP_BUNDLE" --args "${EXTRA_ARGS[@]}"
else
  /usr/bin/open "$APP_BUNDLE"
fi

echo "Launched $APP_BUNDLE (env=$ENV)"
