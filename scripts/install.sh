#!/usr/bin/env bash
# Install WEBA on a bare Ubuntu/Debian host into /opt/weba.
#
# curl -fsSL https://raw.githubusercontent.com/TaskMaster329/windows-event-baseline/main/scripts/install.sh | sudo bash
#
# Env:
#   WEBA_INSTALL_DIR  WEBA_REPO_URL  WEBA_REPO_REF  WEBA_PUBLIC_HOST
#   WEBA_PORT  WEBA_HTTP_PORT  WEBA_SKIP_CLONE  WEBA_VERBOSE=1
set -euo pipefail

REPO_URL="${WEBA_REPO_URL:-https://github.com/TaskMaster329/windows-event-baseline.git}"
REPO_REF="${WEBA_REPO_REF:-main}"
INSTALL_DIR="${WEBA_INSTALL_DIR:-/opt/weba}"
PUBLIC_HOST="${WEBA_PUBLIC_HOST:-}"
WEBA_PORT="${WEBA_PORT:-443}"
WEBA_HTTP_PORT="${WEBA_HTTP_PORT:-80}"
VERBOSE="${WEBA_VERBOSE:-0}"
LOG_FILE="${WEBA_INSTALL_LOG:-/tmp/weba-install.log}"

STEP=0
TOTAL_STEPS=9
SPINNER_PID=""

if [[ -t 1 ]] && [[ "${TERM:-}" != "dumb" ]]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'; C_CYAN=$'\033[36m'; C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'
else
  C_RESET='' C_DIM='' C_BOLD='' C_GREEN='' C_CYAN='' C_RED='' C_YELLOW=''
fi

banner() {
  echo
  echo "${C_CYAN}${C_BOLD} ╭──────────────────────────────────────────╮${C_RESET}"
  echo "${C_CYAN}${C_BOLD} │ WEBA Installer                           │${C_RESET}"
  echo "${C_CYAN}${C_BOLD} │ Windows Event Baseline Analyzer          │${C_RESET}"
  echo "${C_CYAN}${C_BOLD} ╰──────────────────────────────────────────╯${C_RESET}"
  echo
  echo "  ${C_DIM}Quiet install · details → ${LOG_FILE}${C_RESET}"
  echo
}

die() {
  stop_spinner
  echo
  echo "  ${C_RED}${C_BOLD}✗ $1${C_RESET}" >&2
  if [[ -f "$LOG_FILE" ]]; then
    echo "  ${C_DIM}Last log lines:${C_RESET}" >&2
    tail -n 20 "$LOG_FILE" 2>/dev/null | sed 's/^/    /' >&2 || true
    echo "  ${C_DIM}Full log: ${LOG_FILE}${C_RESET}" >&2
  fi
  echo
  exit 1
}

stop_spinner() {
  if [[ -n "${SPINNER_PID}" ]] && kill -0 "$SPINNER_PID" 2>/dev/null; then
    kill "$SPINNER_PID" 2>/dev/null || true
    wait "$SPINNER_PID" 2>/dev/null || true
  fi
  SPINNER_PID=""
  printf '\r\033[K' 2>/dev/null || true
}

spin_while() {
  local msg="$1"
  local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
  local i=0
  while true; do
    printf '\r  %s%s%s  %s%s%s' "$C_CYAN" "${frames[i]}" "$C_RESET" "$C_DIM" "$msg" "$C_RESET"
    i=$(( (i + 1) % ${#frames[@]} ))
    sleep 0.08
  done
}

begin_step() {
  STEP=$((STEP + 1))
  local msg="$1"
  stop_spinner
  if [[ "$VERBOSE" == "1" ]]; then
    echo "  ${C_CYAN}…${C_RESET} [${STEP}/${TOTAL_STEPS}] ${msg}"
  else
    spin_while "[${STEP}/${TOTAL_STEPS}] ${msg}" &
    SPINNER_PID=$!
    disown "$SPINNER_PID" 2>/dev/null || true
  fi
}

ok_step() {
  local msg="${1:-done}"
  stop_spinner
  echo "  ${C_GREEN}✓${C_RESET} [${STEP}/${TOTAL_STEPS}] ${msg}"
}

run_quiet() {
  local fail_msg="$1"
  shift
  {
    echo
    echo "──── $(date -Is) :: $*"
    if [[ "$VERBOSE" == "1" ]]; then
      "$@"
    else
      "$@" >>"$LOG_FILE" 2>&1
    fi
  } || die "$fail_msg"
}

need_root() {
  [[ "${EUID}" -eq 0 ]] || die "Run as root: sudo bash"
}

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
  echo "${ip:-localhost}"
}

rand_secret() { openssl rand -hex 24; }

step_prereqs() {
  begin_step "Checking system"
  [[ -f /etc/os-release ]] || die "Unsupported OS (need Ubuntu/Debian)"
  # shellcheck source=/dev/null
  . /etc/os-release
  case "${ID:-}" in
    ubuntu|debian) ;;
    *) die "Unsupported distro '${ID:-unknown}' (need Ubuntu/Debian)" ;;
  esac
  : >"$LOG_FILE"
  chmod 600 "$LOG_FILE" 2>/dev/null || true
  ok_step "System ready (${ID} ${VERSION_CODENAME:-})"
}

step_docker() {
  begin_step "Installing Docker"
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok_step "Docker already installed"
    return
  fi
  # shellcheck source=/dev/null
  . /etc/os-release
  export DEBIAN_FRONTEND=noninteractive
  run_quiet "Failed to update package index" apt-get update -y
  run_quiet "Failed to install prerequisites" apt-get install -y ca-certificates curl gnupg git openssl
  install -m 0755 -d /etc/apt/keyrings
  if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
    run_quiet "Failed to download Docker GPG key" \
      curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
  fi
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  run_quiet "Failed to refresh Docker apt repo" apt-get update -y
  run_quiet "Failed to install Docker Engine" \
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  run_quiet "Failed to start Docker" systemctl enable --now docker
  ok_step "Docker Engine installed"
}

step_sources() {
  begin_step "Downloading WEBA"
  if [[ "${WEBA_SKIP_CLONE:-0}" == "1" ]]; then
    [[ -d "$INSTALL_DIR/deploy" ]] || die "WEBA_SKIP_CLONE=1 but ${INSTALL_DIR}/deploy is missing"
    ok_step "Using existing files"
    return
  fi
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    run_quiet "Failed to update repository" \
      bash -c "git -C '$INSTALL_DIR' fetch --depth 1 origin '$REPO_REF' && git -C '$INSTALL_DIR' checkout -q FETCH_HEAD"
    ok_step "Updated to ${REPO_REF}"
  else
    mkdir -p "$(dirname "$INSTALL_DIR")"
    local preserve=""
    if [[ -d "$INSTALL_DIR/data" ]]; then
      preserve="$(mktemp -d /tmp/weba-data.XXXXXX)"
      mv "$INSTALL_DIR/data" "$preserve/data"
      [[ -d "$INSTALL_DIR/backups" ]] && mv "$INSTALL_DIR/backups" "$preserve/backups"
    fi
    rm -rf "$INSTALL_DIR"
    run_quiet "Failed to download repository" \
      git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$INSTALL_DIR"
    if [[ -n "$preserve" && -d "$preserve/data" ]]; then
      rm -rf "$INSTALL_DIR/data"
      mv "$preserve/data" "$INSTALL_DIR/data"
      [[ -d "$preserve/backups" ]] && mv "$preserve/backups" "$INSTALL_DIR/backups"
      rm -rf "$preserve"
    fi
    ok_step "Downloaded (${REPO_REF})"
  fi
  mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/backups"
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    git -C "$INSTALL_DIR" rev-parse HEAD > "$INSTALL_DIR/data/installed.commit" || true
    chmod 0664 "$INSTALL_DIR/data/installed.commit" 2>/dev/null || true
  fi
  # API container runs as uid 10001
  chown -R 10001:10001 "$INSTALL_DIR/data" "$INSTALL_DIR/backups" 2>/dev/null || true
  chmod 0775 "$INSTALL_DIR/data" "$INSTALL_DIR/backups" 2>/dev/null || true
}

step_config() {
  begin_step "Writing configuration"
  local be="$INSTALL_DIR/configs/backend.env"
  local bex="$INSTALL_DIR/configs/backend.env.example"
  [[ -f "$bex" ]] || die "Missing ${bex}"
  if [[ ! -f "$be" ]]; then
    umask 077
    cp "$bex" "$be"
    chmod 600 "$be"
  fi

  local ef="$INSTALL_DIR/deploy/.env"
  local efx="$INSTALL_DIR/deploy/.env.example"
  local docker_gid
  docker_gid="$(getent group docker | cut -d: -f3 || true)"
  [[ -n "$docker_gid" ]] || die "Docker group not found"

  local app_ver=""
  if [[ -f "$INSTALL_DIR/VERSION" ]]; then
    app_ver="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION")"
  fi

  if [[ ! -f "$ef" ]]; then
    umask 077
    cp "$efx" "$ef"
    if [[ -n "$app_ver" ]]; then
      sed -i "s|^APP_VERSION=.*|APP_VERSION=${app_ver}|" "$ef"
    fi
    sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand_secret)|" "$ef"
    sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(rand_secret)|" "$ef"
    sed -i "s|^UPDATER_TOKEN=.*|UPDATER_TOKEN=$(rand_secret)|" "$ef"
    sed -i "s|^WEBA_PORT=.*|WEBA_PORT=${WEBA_PORT}|" "$ef"
    if grep -q '^WEBA_HTTP_PORT=' "$ef"; then
      sed -i "s|^WEBA_HTTP_PORT=.*|WEBA_HTTP_PORT=${WEBA_HTTP_PORT}|" "$ef"
    else
      echo "WEBA_HTTP_PORT=${WEBA_HTTP_PORT}" >> "$ef"
    fi
    if [[ -n "$PUBLIC_HOST" ]]; then
      if grep -q '^WEBA_PUBLIC_HOST=' "$ef"; then
        sed -i "s|^WEBA_PUBLIC_HOST=.*|WEBA_PUBLIC_HOST=${PUBLIC_HOST}|" "$ef"
      else
        echo "WEBA_PUBLIC_HOST=${PUBLIC_HOST}" >> "$ef"
      fi
    fi
    sed -i "s|^DOCKER_GID=.*|DOCKER_GID=${docker_gid}|" "$ef"
    sed -i "s|^GITHUB_REPO=.*|GITHUB_REPO=TaskMaster329/windows-event-baseline|" "$ef"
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
    if ! grep -q '^WEBA_HTTP_PORT=' "$ef"; then
      echo "WEBA_HTTP_PORT=${WEBA_HTTP_PORT}" >> "$ef"
    fi
    if [[ -n "$PUBLIC_HOST" ]]; then
      if grep -q '^WEBA_PUBLIC_HOST=' "$ef"; then
        sed -i "s|^WEBA_PUBLIC_HOST=.*|WEBA_PUBLIC_HOST=${PUBLIC_HOST}|" "$ef"
      else
        echo "WEBA_PUBLIC_HOST=${PUBLIC_HOST}" >> "$ef"
      fi
    fi
  fi

  # Self-signed TLS for edge nginx (idempotent).
  WEBA_PUBLIC_HOST="${PUBLIC_HOST:-${WEBA_PUBLIC_HOST:-weba.local}}" \
    bash "$INSTALL_DIR/scripts/ensure-tls-cert.sh"

  chown -R 10001:10001 "$INSTALL_DIR/data" "$INSTALL_DIR/backups" 2>/dev/null || true
  ok_step "Configuration ready"
}

step_service() {
  begin_step "Registering system service"
  chmod 0755 \
    "$INSTALL_DIR/scripts/systemd-exec.sh" \
    "$INSTALL_DIR/scripts/apply-update.sh" \
    "$INSTALL_DIR/scripts/manual-update.sh" \
    "$INSTALL_DIR/scripts/hard-update.sh" \
    "$INSTALL_DIR/scripts/ensure-tls-cert.sh" \
    "$INSTALL_DIR/scripts/install.sh"
  install -m 0644 "$INSTALL_DIR/packaging/systemd/weba.service" /etc/systemd/system/weba.service
  install -m 0644 "$INSTALL_DIR/packaging/systemd/weba-update.service" /etc/systemd/system/weba-update.service
  install -m 0644 "$INSTALL_DIR/packaging/systemd/weba-update.path" /etc/systemd/system/weba-update.path
  # Patch install path if non-default
  if [[ "$INSTALL_DIR" != "/opt/weba" ]]; then
    sed -i "s|/opt/weba|${INSTALL_DIR}|g" /etc/systemd/system/weba.service
    sed -i "s|/opt/weba|${INSTALL_DIR}|g" /etc/systemd/system/weba-update.service
    sed -i "s|/opt/weba|${INSTALL_DIR}|g" /etc/systemd/system/weba-update.path
  fi
  run_quiet "Failed to reload systemd" systemctl daemon-reload
  run_quiet "Failed to enable service" systemctl enable weba.service
  run_quiet "Failed to enable update watcher" systemctl enable --now weba-update.path
  ok_step "Service registered"
}

step_build_start() {
  begin_step "Building images"
  run_quiet "Failed to build images" bash "$INSTALL_DIR/scripts/systemd-exec.sh" build
  ok_step "Images built"

  begin_step "Starting WEBA"
  {
    echo
    echo "──── $(date -Is) :: systemctl start weba"
    if systemctl is-active --quiet weba.service 2>/dev/null; then
      systemctl restart weba.service
    else
      systemctl start weba.service
    fi
  } >>"$LOG_FILE" 2>&1 || {
    {
      echo "──── compose ps / api logs after failed start ────"
      docker compose --env-file "$INSTALL_DIR/deploy/.env" -f "$INSTALL_DIR/deploy/docker-compose.yml" ps -a 2>&1 || true
      docker compose --env-file "$INSTALL_DIR/deploy/.env" -f "$INSTALL_DIR/deploy/docker-compose.yml" logs --tail=120 api 2>&1 || true
    } >>"$LOG_FILE" 2>&1 || true
    die "Failed to start weba.service (see api logs above / journalctl -u weba -n 80)"
  }
  ok_step "Service started"
}

step_ready() {
  begin_step "Waiting for health check"
  local i
  for i in $(seq 1 60); do
    if curl -fkSs "https://127.0.0.1:${WEBA_PORT}/api/health" >/dev/null 2>&1; then
      ok_step "WEBA is healthy (HTTPS)"
      return 0
    fi
    sleep 3
  done
  stop_spinner
  echo "  ${C_YELLOW}!${C_RESET} [${STEP}/${TOTAL_STEPS}] Health check timed out (stack may still be starting)"
  return 0
}

wait_for_admin_credentials() {
  # API bootstrap writes this on first start (volume: data/).
  local cred_file="${INSTALL_DIR}/data/initial_admin_credentials.txt"
  local i
  for i in $(seq 1 40); do
    if [[ -f "$cred_file" ]] && grep -q '^email=' "$cred_file" && grep -q '^password=' "$cred_file"; then
      echo "$cred_file"
      return 0
    fi
    sleep 2
  done
  echo ""
  return 1
}

print_admin_credentials() {
  local cred_file="$1"
  local email password
  if [[ -z "$cred_file" || ! -f "$cred_file" ]]; then
    echo
    echo "  ${C_YELLOW}${C_BOLD}Admin credentials${C_RESET}"
    echo "  ${C_YELLOW}Файл ещё не появился. Проверьте логи API и:${C_RESET}"
    echo "  ${C_DIM}${INSTALL_DIR}/data/initial_admin_credentials.txt${C_RESET}"
    echo "  ${C_DIM}docker compose -f ${INSTALL_DIR}/deploy/docker-compose.yml logs api | grep -i bootstrap${C_RESET}"
    return 0
  fi
  email="$(awk -F= '/^email=/{print substr($0,7); exit}' "$cred_file" | tr -d '\r')"
  password="$(awk -F= '/^password=/{print substr($0,10); exit}' "$cred_file" | tr -d '\r')"
  echo
  echo "  ${C_YELLOW}${C_BOLD}╭──────────────────────────────────────────╮${C_RESET}"
  echo "  ${C_YELLOW}${C_BOLD}│  ПЕРВИЧНЫЙ ВХОД (сохраните и удалите)    │${C_RESET}"
  echo "  ${C_YELLOW}${C_BOLD}╰──────────────────────────────────────────╯${C_RESET}"
  echo
  echo "  ${C_BOLD}User / Email${C_RESET}  ${email}"
  echo "  ${C_BOLD}Password${C_RESET}      ${password}"
  echo
  echo "  ${C_BOLD}Файл${C_RESET}         ${cred_file}"
  echo
  echo "  ${C_RED}${C_BOLD}ВНИМАНИЕ:${C_RESET} ${C_RED}удалите этот файл сразу после входа!${C_RESET}"
  echo "  ${C_DIM}rm -f ${cred_file}${C_RESET}"
  echo "  ${C_DIM}WARNING: delete the credentials file after first login.${C_RESET}"
  echo
}

summary() {
  local host="$1"
  local cred_file=""
  echo
  echo "  ${C_GREEN}${C_BOLD}╭──────────────────────────────────────────╮${C_RESET}"
  echo "  ${C_GREEN}${C_BOLD}│ Installation complete                    │${C_RESET}"
  echo "  ${C_GREEN}${C_BOLD}╰──────────────────────────────────────────╯${C_RESET}"
  echo
  echo "  ${C_BOLD}URL${C_RESET}      https://${host}:${WEBA_PORT}/"
  echo "  ${C_BOLD}TLS${C_RESET}      self-signed → ${INSTALL_DIR}/deploy/certs/"
  echo "  ${C_BOLD}Install${C_RESET}  ${INSTALL_DIR}"
  echo "  ${C_BOLD}Data${C_RESET}     ${INSTALL_DIR}/data"
  echo "  ${C_BOLD}Backups${C_RESET}  ${INSTALL_DIR}/backups"
  echo "  ${C_BOLD}Compose${C_RESET}  ${INSTALL_DIR}/deploy/.env"
  echo
  echo "  ${C_BOLD}Manage${C_RESET}"
  echo "  ${C_DIM}systemctl start|stop|restart|reload|status weba${C_RESET}"
  echo "  ${C_DIM}Updates: UI → Настройки → Проверить обновления${C_RESET}"
  echo "  ${C_DIM}Browser will warn about the self-signed certificate — that is expected.${C_RESET}"

  begin_step "Reading initial admin credentials"
  cred_file="$(wait_for_admin_credentials || true)"
  if [[ -n "$cred_file" ]]; then
    ok_step "Credentials file ready"
  else
    stop_spinner
    echo "  ${C_YELLOW}!${C_RESET} [${STEP}/${TOTAL_STEPS}] Credentials file not ready yet"
  fi
  print_admin_credentials "$cred_file"
}

main() {
  need_root
  banner
  trap 'stop_spinner' EXIT

  step_prereqs
  step_docker
  step_sources
  local host
  host="$(detect_public_host)"
  step_config
  step_service
  step_build_start
  step_ready
  summary "$host"
}

main "$@"
