#!/usr/bin/env bash
# Helper invoked by systemd (and install.sh) to manage the Compose stack.
# Usage: systemd-exec.sh start|stop|reload|build
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY="$ROOT/deploy"
COMPOSE=(docker compose --env-file .env)

[[ -d "$DEPLOY" ]] || { echo "missing deploy dir: $DEPLOY" >&2; exit 1; }
cd "$DEPLOY"
[[ -f .env ]] || { echo "missing $DEPLOY/.env" >&2; exit 1; }

# Ensure self-signed TLS material exists before nginx starts.
bash "$ROOT/scripts/ensure-tls-cert.sh"

dump_api_logs() {
  echo "──── api container status / recent logs ────" >&2
  "${COMPOSE[@]}" ps -a api 2>&1 | sed 's/^/  /' >&2 || true
  "${COMPOSE[@]}" logs --tail=80 api 2>&1 | sed 's/^/  /' >&2 || true
}

cmd="${1:-}"
case "$cmd" in
  start)
    if ! "${COMPOSE[@]}" up -d --remove-orphans --wait --wait-timeout 420; then
      dump_api_logs
      exit 1
    fi
    ;;
  stop)
    "${COMPOSE[@]}" stop
    ;;
  reload)
    if ! "${COMPOSE[@]}" up -d --remove-orphans --wait --wait-timeout 420; then
      dump_api_logs
      exit 1
    fi
    ;;
  build)
    "${COMPOSE[@]}" build
    ;;
  *)
    echo "usage: $0 start|stop|reload|build" >&2
    exit 1
    ;;
esac
