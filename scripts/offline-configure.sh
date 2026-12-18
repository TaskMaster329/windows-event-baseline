#!/usr/bin/env bash
# Write first-boot config for offline/.deb installs (idempotent).
# Usage: offline-configure.sh [/opt/ea]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/install-root.sh"

INSTALL_DIR="${1:-$(ea_resolve_root)}"
# Migrate leftover runtime from legacy path when packaging landed on /opt/ea.
if [[ -d "$EA_LEGACY_ROOT" && ! -L "$EA_LEGACY_ROOT" && "$INSTALL_DIR" == "$EA_DEFAULT_ROOT" ]]; then
  INSTALL_DIR="$(ea_migrate_legacy_root "$EA_DEFAULT_ROOT")"
fi
export EA_INSTALL_DIR="$INSTALL_DIR"
export WEBA_INSTALL_DIR="$INSTALL_DIR"

WEBA_PORT="${WEBA_PORT:-443}"
WEBA_HTTP_PORT="${WEBA_HTTP_PORT:-80}"
PUBLIC_HOST="${WEBA_PUBLIC_HOST:-}"

rand_secret() { openssl rand -hex 24; }

detect_public_host() {
  if [[ -n "$PUBLIC_HOST" ]]; then
    echo "$PUBLIC_HOST"
    return
  fi
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')" || true
  if [[ -z "$ip" ]]; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')" || true
  fi
  echo "${ip:-weba.local}"
}

[[ -d "$INSTALL_DIR/deploy" ]] || { echo "missing $INSTALL_DIR/deploy" >&2; exit 1; }

mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/backups" "$INSTALL_DIR/deploy/certs"
chown -R 10001:10001 "$INSTALL_DIR/data" "$INSTALL_DIR/backups" 2>/dev/null || true
chmod 0775 "$INSTALL_DIR/data" "$INSTALL_DIR/backups" 2>/dev/null || true

be="$INSTALL_DIR/configs/backend.env"
bex="$INSTALL_DIR/configs/backend.env.example"
if [[ ! -f "$be" && -f "$bex" ]]; then
  umask 077
  cp "$bex" "$be"
  chmod 600 "$be"
fi

ef="$INSTALL_DIR/deploy/.env"
efx="$INSTALL_DIR/deploy/.env.example"
docker_gid="$(getent group docker | cut -d: -f3 || true)"
[[ -n "$docker_gid" ]] || docker_gid="999"

app_ver=""
[[ -f "$INSTALL_DIR/VERSION" ]] && app_ver="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION")"

host="$(detect_public_host)"

if [[ ! -f "$ef" ]]; then
  umask 077
  cp "$efx" "$ef"
  [[ -n "$app_ver" ]] && sed -i "s|^APP_VERSION=.*|APP_VERSION=${app_ver}|" "$ef"
  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand_secret)|" "$ef"
  sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(rand_secret)|" "$ef"
  sed -i "s|^UPDATER_TOKEN=.*|UPDATER_TOKEN=$(rand_secret)|" "$ef"
  sed -i "s|^WEBA_PORT=.*|WEBA_PORT=${WEBA_PORT}|" "$ef"
  if grep -q '^WEBA_HTTP_PORT=' "$ef"; then
    sed -i "s|^WEBA_HTTP_PORT=.*|WEBA_HTTP_PORT=${WEBA_HTTP_PORT}|" "$ef"
  else
    echo "WEBA_HTTP_PORT=${WEBA_HTTP_PORT}" >> "$ef"
  fi
  if grep -q '^WEBA_PUBLIC_HOST=' "$ef"; then
    sed -i "s|^WEBA_PUBLIC_HOST=.*|WEBA_PUBLIC_HOST=${host}|" "$ef"
  else
    echo "WEBA_PUBLIC_HOST=${host}" >> "$ef"
  fi
  sed -i "s|^DOCKER_GID=.*|DOCKER_GID=${docker_gid}|" "$ef"
  # Air-gap: no GitHub update checks
  sed -i "s|^GITHUB_REPO=.*|GITHUB_REPO=|" "$ef"
  chmod 600 "$ef"
else
  if [[ -n "$app_ver" ]]; then
    if grep -q '^APP_VERSION=' "$ef"; then
      sed -i "s|^APP_VERSION=.*|APP_VERSION=${app_ver}|" "$ef"
    else
      echo "APP_VERSION=${app_ver}" >> "$ef"
    fi
  fi
  if grep -q '^DOCKER_GID=' "$ef"; then
    sed -i "s|^DOCKER_GID=.*|DOCKER_GID=${docker_gid}|" "$ef"
  else
    echo "DOCKER_GID=${docker_gid}" >> "$ef"
  fi
fi

WEBA_PUBLIC_HOST="$host" bash "$INSTALL_DIR/scripts/ensure-tls-cert.sh"

if [[ -d /etc/systemd/system ]]; then
  ea_install_systemd_units "$INSTALL_DIR"
fi

echo "configured host=${host} port=${WEBA_PORT} dir=${INSTALL_DIR}"
