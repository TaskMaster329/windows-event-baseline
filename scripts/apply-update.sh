#!/usr/bin/env bash
# Host-side updater triggered when data/update.requested appears.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/install-root.sh"

# In-app / git updates must keep the live install root. 1.7.x apply-update
# refreshes weba.* units after checkout and does not re-exec this script, so
# packaging weba.* units stay on /opt/weba. Path migrate /opt/weba→/opt/ea is
# deb/postinst only (EA_MIGRATE_ROOT=1 to force here).
if [[ "${EA_MIGRATE_ROOT:-0}" == "1" && -d "$EA_LEGACY_ROOT" && ! -L "$EA_LEGACY_ROOT" ]]; then
  ea_stop_services
  NEW_ROOT="$(ea_migrate_legacy_root "$EA_DEFAULT_ROOT")"
  export EA_INSTALL_DIR="$NEW_ROOT"
  export WEBA_INSTALL_DIR="$NEW_ROOT"
  if [[ "${EA_UPDATE_REEXEC:-}" != "1" && -f "$NEW_ROOT/scripts/apply-update.sh" ]]; then
    export EA_UPDATE_REEXEC=1
    exec /bin/bash "$NEW_ROOT/scripts/apply-update.sh"
  fi
fi

# Prefer the directory this script lives in (handles /opt/weba and /opt/ea).
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -L "$ROOT" ]]; then
  ROOT="$(readlink -f "$ROOT" 2>/dev/null || printf '%s' "$ROOT")"
fi
export EA_INSTALL_DIR="$ROOT"
export WEBA_INSTALL_DIR="$ROOT"

MARKER="${ROOT}/data/update.requested"
PROGRESS="${ROOT}/data/update.progress"
LOG="${ROOT}/data/update.log"
BACKUP_DIR="${ROOT}/backups"
DEPLOY="${ROOT}/deploy"

mkdir -p "$ROOT/data" "$BACKUP_DIR"
exec >>"$LOG" 2>&1

# Git on Windows/WSL or checkouts without filemode often drop +x; always restore it.
fix_script_perms() {
  local dir="${1:-$ROOT/scripts}"
  if [[ -d "$dir" ]]; then
    chmod a+x "$dir"/*.sh 2>/dev/null || true
    echo "script_perms=fixed under ${dir}"
  fi
}

refresh_systemd_units() {
  ea_install_systemd_units "$ROOT"
  if [[ "$ROOT" == "/opt/ea" ]]; then
    systemctl enable ea-update.path >/dev/null 2>&1 || true
    systemctl disable weba-update.path >/dev/null 2>&1 || true
  else
    systemctl enable --now weba-update.path >/dev/null 2>&1 || true
  fi
}

set_progress() {
  local pct="$1" phase="$2" msg="$3"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"percent":%s,"phase":"%s","message":"%s","updatedAt":"%s","done":false}\n' \
    "$pct" "$phase" "$msg" "$ts" > "$PROGRESS"
  echo "[progress] ${pct}% ${phase}: ${msg}"
}

cleanup() {
  local ec=$?
  rm -f "$MARKER"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ $ec -eq 0 ]]; then
    printf '{"percent":100,"phase":"complete","message":"Update finished","updatedAt":"%s","done":true}\n' \
      "$ts" > "$PROGRESS"
  else
    printf '{"percent":0,"phase":"failed","message":"Update failed (exit %s) — see update.log","updatedAt":"%s","done":true,"error":"exit %s"}\n' \
      "$ec" "$ts" "$ec" > "$PROGRESS"
  fi
  echo "==== $(date -Is) update finished exit=${ec} ===="
  exit "$ec"
}
trap cleanup EXIT

echo "==== $(date -Is) update start root=${ROOT} ===="
set_progress 5 queued "Host apply started"

TARGET_VERSION=""
HARD_MODE=0
if [[ -f "$MARKER" ]]; then
  TARGET_VERSION="$(awk -F= '/^toVersion=/{print $2; exit}' "$MARKER" | tr -d '\r')"
  MODE_RAW="$(awk -F= '/^mode=/{print $2; exit}' "$MARKER" | tr -d '\r')"
  HARD_RAW="$(awk -F= '/^hard=/{print $2; exit}' "$MARKER" | tr -d '\r')"
  if [[ "${MODE_RAW}" == "hard" || "${HARD_RAW}" == "1" || "${HARD_RAW}" == "true" ]]; then
    HARD_MODE=1
  fi
fi
TARGET_VERSION="${TARGET_VERSION#v}"
echo "target_version=${TARGET_VERSION:-unknown} hard_mode=${HARD_MODE}"

cd "$ROOT"
PREV_IMAGES_FILE="${BACKUP_DIR}/previous-images.env"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP="${BACKUP_DIR}/pg_${stamp}.sql"

set_progress 15 backup "Creating PostgreSQL backup"
cd "$DEPLOY"
# shellcheck disable=SC1091
set -a
# shellcheck source=/dev/null
source .env
set +a
docker compose --env-file .env exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-weba}" "${POSTGRES_DB:-weba}" > "$DUMP"
docker compose --env-file .env images > "${BACKUP_DIR}/images_${stamp}.txt" || true

# Remember currently running image IDs for rollback.
{
  echo "API_IMAGE_ID=$(docker compose --env-file .env images -q api | head -n1 || true)"
  echo "FRONTEND_IMAGE_ID=$(docker compose --env-file .env images -q frontend | head -n1 || true)"
} > "$PREV_IMAGES_FILE"

if [[ "$HARD_MODE" -eq 1 ]]; then
  # Wipe stuck UI status (e.g. «90% · health — Waiting for health check»).
  rm -f "$PROGRESS"
  set_progress 0 hard "Hard update: cleared previous stuck progress"
  set_progress 28 prepare "Hard update: reset --hard, clean, build --no-cache"
fi

set_progress 30 fetch "Fetching release sources"
if [[ -d "$ROOT/.git" ]]; then
  # Appliance install: discard local edits to tracked files so checkout cannot abort.
  # Persist runtime state outside git: data/, backups/, deploy/.env, configs/backend.env.
  git -C "$ROOT" fetch --tags --force origin
  git -C "$ROOT" fetch --depth 1 origin main || true
  git -C "$ROOT" reset --hard HEAD || true
  # Abort any half-finished rebase/merge that blocks checkout.
  git -C "$ROOT" merge --abort >/dev/null 2>&1 || true
  git -C "$ROOT" rebase --abort >/dev/null 2>&1 || true
  git -C "$ROOT" cherry-pick --abort >/dev/null 2>&1 || true
  git -C "$ROOT" clean -fd \
    -e data \
    -e backups \
    -e deploy/.env \
    -e deploy/certs \
    -e configs/backend.env \
    -e deploy/docker-compose.override.yml \
    || true

  if [[ "$HARD_MODE" -eq 1 ]]; then
    # Extra scrub of untracked junk that previously blocked checkout.
    git -C "$ROOT" clean -fd \
      -e data \
      -e backups \
      -e deploy/.env \
      -e deploy/certs \
      -e configs/backend.env \
      -e deploy/docker-compose.override.yml \
      || true
  fi

  CHECKOUT_REF=""
  if [[ -n "$TARGET_VERSION" && git -C "$ROOT" rev-parse "v${TARGET_VERSION}" >/dev/null 2>&1 ]]; then
    CHECKOUT_REF="v${TARGET_VERSION}"
  elif [[ -n "$TARGET_VERSION" && git -C "$ROOT" rev-parse "${TARGET_VERSION}" >/dev/null 2>&1 ]]; then
    CHECKOUT_REF="${TARGET_VERSION}"
  fi

  if [[ -n "$CHECKOUT_REF" ]]; then
    if [[ "$HARD_MODE" -eq 1 ]]; then
      # Force detach onto the tag even with dirty index leftovers.
      git -C "$ROOT" checkout -f -q "$CHECKOUT_REF"
      git -C "$ROOT" reset --hard "$CHECKOUT_REF"
    else
      git -C "$ROOT" checkout -q "$CHECKOUT_REF"
      git -C "$ROOT" reset --hard HEAD
    fi
    echo "checkout=${CHECKOUT_REF}"
  else
    git -C "$ROOT" checkout -f -q FETCH_HEAD || git -C "$ROOT" checkout -q FETCH_HEAD
    git -C "$ROOT" reset --hard HEAD
    echo "checkout=$(git -C "$ROOT" rev-parse HEAD) (tag missing, used main tip)"
  fi
else
  echo "WARN: no .git under ${ROOT}; rebuilding from existing tree"
fi

fix_script_perms "$ROOT/scripts"
refresh_systemd_units

if [[ -n "$TARGET_VERSION" && -f "$DEPLOY/.env" ]]; then
  if grep -q '^APP_VERSION=' "$DEPLOY/.env"; then
    sed -i "s|^APP_VERSION=.*|APP_VERSION=${TARGET_VERSION}|" "$DEPLOY/.env"
  else
    echo "APP_VERSION=${TARGET_VERSION}" >> "$DEPLOY/.env"
  fi
  echo "APP_VERSION set to ${TARGET_VERSION}"
fi

if [[ "$HARD_MODE" -eq 1 ]]; then
  set_progress 50 build "Hard rebuild (docker compose build --no-cache --pull)"
  cd "$DEPLOY"
  docker compose --env-file .env build --no-cache --pull
else
  set_progress 50 build "Building stack images"
  cd "$DEPLOY"
  docker compose --env-file .env build
fi

if [[ -d "$ROOT/.git" ]]; then
  git -C "$ROOT" rev-parse HEAD > "$ROOT/data/installed.commit"
  chmod 0664 "$ROOT/data/installed.commit" 2>/dev/null || true
fi

set_progress 70 tls "Ensuring self-signed TLS certificate"
bash "$ROOT/scripts/ensure-tls-cert.sh" || true
# Force HTTPS on 443 + HTTP redirect on 80 (migrate off legacy WEBA_PORT=8080).
if [[ -f "$DEPLOY/.env" ]]; then
  if grep -q '^WEBA_PORT=' "$DEPLOY/.env"; then
    sed -i 's|^WEBA_PORT=.*|WEBA_PORT=443|' "$DEPLOY/.env"
  else
    echo "WEBA_PORT=443" >> "$DEPLOY/.env"
  fi
  if grep -q '^WEBA_HTTP_PORT=' "$DEPLOY/.env"; then
    sed -i 's|^WEBA_HTTP_PORT=.*|WEBA_HTTP_PORT=80|' "$DEPLOY/.env"
  else
    echo "WEBA_HTTP_PORT=80" >> "$DEPLOY/.env"
  fi
fi

set_progress 75 restart "Restarting service"
if [[ "$ROOT" == "/opt/ea" ]] && systemctl list-unit-files ea.service 2>/dev/null | grep -q ea.service; then
  systemctl restart ea.service
elif systemctl list-unit-files weba.service 2>/dev/null | grep -q weba.service; then
  systemctl restart weba.service
else
  docker compose --env-file .env up -d --remove-orphans
fi

set_progress 90 health "Waiting for health check"
ok=0
for _ in $(seq 1 40); do
  if curl -fkSs --connect-timeout 3 --max-time 8 \
    "https://127.0.0.1:${WEBA_PORT:-443}/api/health" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 3
done

if [[ "$ok" != "1" ]]; then
  echo "Health check failed — attempting rollback"
  set_progress 95 rollback "Restoring database and previous stack"
  if [[ -f "$DUMP" ]]; then
    docker compose --env-file .env exec -T postgres \
      psql -U "${POSTGRES_USER:-weba}" -d "${POSTGRES_DB:-weba}" \
      -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" || true
    docker compose --env-file .env exec -T postgres \
      psql -U "${POSTGRES_USER:-weba}" -d "${POSTGRES_DB:-weba}" < "$DUMP" || true
  fi
  if [[ -d "$ROOT/.git" ]] && [[ -f "$ROOT/data/installed.commit.bak" ]]; then
    git -C "$ROOT" checkout -q "$(cat "$ROOT/data/installed.commit.bak")" || true
    docker compose --env-file .env build || true
  fi
  systemctl restart weba.service 2>/dev/null \
    || systemctl restart ea.service 2>/dev/null \
    || docker compose --env-file .env up -d --remove-orphans || true
  exit 1
fi

if [[ -f "$ROOT/data/installed.commit" ]]; then
  cp "$ROOT/data/installed.commit" "$ROOT/data/installed.commit.bak" || true
fi

echo "update ok dump=${DUMP}"
