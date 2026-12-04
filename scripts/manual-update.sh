#!/usr/bin/env bash
# Manual update to a GitHub Release tag (default: latest stable).
#
# Usage:
#   sudo /opt/weba/scripts/manual-update.sh
#   sudo /opt/weba/scripts/manual-update.sh v1.1.1
#   sudo /opt/weba/scripts/manual-update.sh --hard
#   sudo /opt/weba/scripts/manual-update.sh --hard v1.1.6
#   sudo WEBA_INSTALL_DIR=/opt/weba /opt/weba/scripts/manual-update.sh 1.1.1
set -euo pipefail

ROOT="${WEBA_INSTALL_DIR:-/opt/weba}"
DEPLOY="${ROOT}/deploy"
BACKUP_DIR="${ROOT}/backups"
REPO="${WEBA_REPO:-TaskMaster329/windows-event-baseline}"
HARD_MODE=0
REQUESTED=""

for arg in "$@"; do
  case "$arg" in
    --hard|-H)
      HARD_MODE=1
      ;;
    -*)
      echo "Unknown flag: $arg (supported: --hard)" >&2
      exit 1
      ;;
    *)
      REQUESTED="$arg"
      ;;
  esac
done

need_root() {
  [[ "${EUID}" -eq 0 ]] || { echo "Run as root: sudo bash $0" >&2; exit 1; }
}

fix_script_perms() {
  local dir="${1:-$ROOT/scripts}"
  if [[ -d "$dir" ]]; then
    chmod a+x "$dir"/*.sh 2>/dev/null || true
    echo "script_perms=fixed under ${dir}"
  fi
}

refresh_systemd_units() {
  local unit_src="${ROOT}/packaging/systemd"
  [[ -d "$unit_src" ]] || return 0
  install -m 0644 "${unit_src}/weba.service" /etc/systemd/system/weba.service
  install -m 0644 "${unit_src}/weba-update.service" /etc/systemd/system/weba-update.service
  install -m 0644 "${unit_src}/weba-update.path" /etc/systemd/system/weba-update.path
  if [[ "$ROOT" != "/opt/weba" ]]; then
    sed -i "s|/opt/weba|${ROOT}|g" /etc/systemd/system/weba.service
    sed -i "s|/opt/weba|${ROOT}|g" /etc/systemd/system/weba-update.service
    sed -i "s|/opt/weba|${ROOT}|g" /etc/systemd/system/weba-update.path
  fi
  systemctl daemon-reload || true
  systemctl enable --now weba-update.path >/dev/null 2>&1 || true
  echo "systemd_units=refreshed"
}

latest_tag() {
  local tag
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "$tag" ]]; then
    # Fallback without API quota: follow /releases/latest redirect
    tag="$(curl -fsSIL "https://github.com/${REPO}/releases/latest" | tr -d '\r' | awk -F/ 'tolower($0) ~ /^location:/ {print $NF; exit}')"
  fi
  echo "${tag}"
}

normalize_tag() {
  local v="$1"
  v="${v#v}"
  echo "v${v}"
}

need_root
[[ -d "$ROOT/.git" ]] || { echo "Not a git install under ${ROOT}" >&2; exit 1; }
[[ -f "$DEPLOY/.env" ]] || { echo "Missing ${DEPLOY}/.env" >&2; exit 1; }

if [[ -z "$REQUESTED" ]]; then
  REQUESTED="$(latest_tag)"
fi
[[ -n "$REQUESTED" ]] || { echo "Could not determine latest release tag" >&2; exit 1; }
TAG="$(normalize_tag "$REQUESTED")"
VERSION="${TAG#v}"

if [[ "$HARD_MODE" -eq 1 ]]; then
  echo "HARD update ${ROOT} → ${TAG} (reset --hard, clean, build --no-cache)"
else
  echo "Updating ${ROOT} → ${TAG}"
fi
mkdir -p "$BACKUP_DIR" "$ROOT/data"
PROGRESS="${ROOT}/data/update.progress"
MARKER="${ROOT}/data/update.requested"
write_progress() {
  local pct="$1" phase="$2" msg="$3" done_flag="${4:-false}"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"percent":%s,"phase":"%s","message":"%s","updatedAt":"%s","done":%s}\n' \
    "$pct" "$phase" "$msg" "$ts" "$done_flag" > "$PROGRESS"
}
if [[ "$HARD_MODE" -eq 1 ]]; then
  # Drop stuck systemd marker + UI progress (e.g. health @ 90%).
  rm -f "$MARKER" "$PROGRESS"
  write_progress 0 hard "Hard update: cleared stuck progress / marker"
fi
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dump="${BACKUP_DIR}/manual_pg_${stamp}.sql"

echo "[1/5] Backup PostgreSQL → ${dump}"
cd "$DEPLOY"
# shellcheck disable=SC1091
set -a
# shellcheck source=/dev/null
source .env
set +a
docker compose --env-file .env exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-weba}" "${POSTGRES_DB:-weba}" > "$dump"

echo "[2/5] Fetch + checkout ${TAG}"
cd "$ROOT"
git fetch --tags --force origin
git fetch --depth 1 origin main || true
git merge --abort >/dev/null 2>&1 || true
git rebase --abort >/dev/null 2>&1 || true
git cherry-pick --abort >/dev/null 2>&1 || true
git reset --hard HEAD || true
git clean -fd \
  -e data \
  -e backups \
  -e deploy/.env \
  -e deploy/certs \
  -e configs/backend.env \
  -e deploy/docker-compose.override.yml \
  || true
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
if [[ "$HARD_MODE" -eq 1 ]]; then
  git checkout -f -q "$TAG"
  git reset --hard "$TAG"
else
  git checkout -q "$TAG"
  git reset --hard HEAD
fi
fix_script_perms "$ROOT/scripts"
refresh_systemd_units

echo "[3/5] Set APP_VERSION=${VERSION}"
if grep -q '^APP_VERSION=' "$DEPLOY/.env"; then
  sed -i "s|^APP_VERSION=.*|APP_VERSION=${VERSION}|" "$DEPLOY/.env"
else
  echo "APP_VERSION=${VERSION}" >> "$DEPLOY/.env"
fi

echo "[4/5] Build images"
if [[ "$HARD_MODE" -eq 1 ]]; then
  cd "$DEPLOY"
  docker compose --env-file .env build --no-cache --pull
  cd "$ROOT"
else
  bash "$ROOT/scripts/systemd-exec.sh" build
fi

echo "[5/5] Restart service"
if systemctl is-active --quiet weba.service 2>/dev/null || systemctl list-unit-files weba.service 2>/dev/null | grep -q weba.service; then
  systemctl restart weba.service
else
  bash "$ROOT/scripts/systemd-exec.sh" reload
fi

bash "$ROOT/scripts/ensure-tls-cert.sh" || true
port="$(awk -F= '/^WEBA_PORT=/{print $2; exit}' "$DEPLOY/.env" | tr -d '\r')"
port="${port:-443}"
if [[ "$HARD_MODE" -eq 1 ]]; then
  write_progress 90 health "Waiting for health check"
fi
ok=0
for _ in $(seq 1 40); do
  if curl -fkSs --connect-timeout 3 --max-time 8 \
    "https://127.0.0.1:${port}/api/health" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 3
done

if [[ "$ok" != "1" ]]; then
  write_progress 0 failed "Health check timed out — see update.log / systemctl status weba" true
  echo "Update finished, but health check timed out. Check: systemctl status weba"
  echo "Backup kept at: ${dump}"
  exit 1
fi

write_progress 100 complete "Update finished" true
rm -f "$MARKER"
echo
echo "OK: updated to ${TAG}"
echo "Backup: ${dump}"
echo "Health: https://127.0.0.1:${port}/api/health  (self-signed → curl -k)"
echo "git:    $(git -C "$ROOT" rev-parse --short HEAD)"
