#!/usr/bin/env bash
# Shared install-root helpers for Event Analyzer (WEBA lineage).
# Canonical path: /opt/ea  |  legacy path: /opt/weba
#
# Source from other scripts:
#   # shellcheck source=/dev/null
#   source "$(dirname "$0")/install-root.sh"
set -euo pipefail

EA_LEGACY_ROOT="${EA_LEGACY_ROOT:-/opt/weba}"
EA_DEFAULT_ROOT="${EA_DEFAULT_ROOT:-/opt/ea}"

ea_resolve_root() {
  local root="${EA_INSTALL_DIR:-${WEBA_INSTALL_DIR:-}}"
  if [[ -z "$root" ]]; then
    if [[ -d "$EA_DEFAULT_ROOT" ]]; then
      root="$EA_DEFAULT_ROOT"
    elif [[ -d "$EA_LEGACY_ROOT" && ! -L "$EA_LEGACY_ROOT" ]]; then
      root="$EA_LEGACY_ROOT"
    else
      root="$EA_DEFAULT_ROOT"
    fi
  fi
  if [[ -L "$root" ]]; then
    root="$(readlink -f "$root" 2>/dev/null || printf '%s' "$EA_DEFAULT_ROOT")"
  fi
  printf '%s\n' "$root"
}

ea_merge_tree() {
  local src="$1" dst="$2"
  [[ -e "$src" ]] || return 0
  if [[ ! -e "$dst" ]]; then
    mkdir -p "$(dirname "$dst")"
    mv "$src" "$dst"
    return 0
  fi
  if [[ -d "$src" && -d "$dst" ]]; then
    # Prefer existing dst content; fill gaps from src.
    local item
    shopt -s dotglob nullglob
    for item in "$src"/*; do
      local base
      base="$(basename "$item")"
      if [[ ! -e "$dst/$base" ]]; then
        mv "$item" "$dst/$base"
      fi
    done
    shopt -u dotglob nullglob
    rm -rf "$src" 2>/dev/null || true
    return 0
  fi
  # File conflict: keep dst, drop src.
  rm -rf "$src" 2>/dev/null || true
}

# One-shot /opt/weba → /opt/ea. Preserves data/, backups/, deploy/.env, certs, backend.env.
# Returns 0 and prints the active root.
ea_migrate_legacy_root() {
  local target="${1:-$EA_DEFAULT_ROOT}"
  local legacy="$EA_LEGACY_ROOT"

  if [[ -L "$legacy" ]]; then
    # Already a compat symlink — ensure target exists.
    if [[ -d "$target" ]]; then
      printf '%s\n' "$target"
      return 0
    fi
  fi

  if [[ -d "$legacy" && ! -L "$legacy" ]]; then
    if [[ ! -d "$target" ]]; then
      echo "ea: migrating install root ${legacy} → ${target}" >&2
      mv "$legacy" "$target"
    else
      echo "ea: merging leftover ${legacy} into ${target}" >&2
      ea_merge_tree "$legacy/data" "$target/data"
      ea_merge_tree "$legacy/backups" "$target/backups"
      ea_merge_tree "$legacy/deploy/.env" "$target/deploy/.env"
      ea_merge_tree "$legacy/deploy/certs" "$target/deploy/certs"
      ea_merge_tree "$legacy/configs/backend.env" "$target/configs/backend.env"
      # Drop remaining packaged leftovers; keep nothing that blocks symlink.
      rm -rf "$legacy" 2>/dev/null || true
    fi
  fi

  mkdir -p "$target"
  # Compat symlink for muscle memory / old docs.
  if [[ ! -e "$legacy" ]]; then
    ln -sfn "$target" "$legacy" 2>/dev/null || true
  elif [[ -d "$legacy" && ! -L "$legacy" ]]; then
    # Still a real dir (merge incomplete) — leave it; caller uses target.
    true
  fi

  printf '%s\n' "$target"
}

ea_patch_unit_paths() {
  local root="$1"
  local unit="$2"
  [[ -f "$unit" ]] || return 0
  sed -i "s|/opt/ea|${root}|g; s|/opt/weba|${root}|g" "$unit"
}

ea_install_systemd_units() {
  local root="$1"
  local unit_src="${root}/packaging/systemd"
  [[ -d "$unit_src" ]] || return 0

  if [[ "$root" == "$EA_LEGACY_ROOT" || "$root" == "/opt/weba" ]]; then
    # Git / in-app updates from ≤1.7.x only refresh weba.* units. Keep them on /opt/weba.
    install -m 0644 "${unit_src}/weba.service" /etc/systemd/system/weba.service
    install -m 0644 "${unit_src}/weba-update.service" /etc/systemd/system/weba-update.service
    install -m 0644 "${unit_src}/weba-update.path" /etc/systemd/system/weba-update.path
    ea_patch_unit_paths "$root" /etc/systemd/system/weba.service
    ea_patch_unit_paths "$root" /etc/systemd/system/weba-update.service
    ea_patch_unit_paths "$root" /etc/systemd/system/weba-update.path
    systemctl daemon-reload || true
    systemctl enable weba.service >/dev/null 2>&1 || true
    echo "systemd_units=weba (root=${root})"
    return 0
  fi

  # Deb /opt/ea installs: primary ea.* with Alias=weba.service.
  systemctl disable --now weba-update.path >/dev/null 2>&1 || true
  systemctl disable weba.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/weba.service \
    /etc/systemd/system/weba-update.service \
    /etc/systemd/system/weba-update.path

  install -m 0644 "${unit_src}/ea.service" /etc/systemd/system/ea.service
  install -m 0644 "${unit_src}/ea-update.service" /etc/systemd/system/ea-update.service
  install -m 0644 "${unit_src}/ea-update.path" /etc/systemd/system/ea-update.path
  ea_patch_unit_paths "$root" /etc/systemd/system/ea.service
  ea_patch_unit_paths "$root" /etc/systemd/system/ea-update.service
  ea_patch_unit_paths "$root" /etc/systemd/system/ea-update.path

  systemctl daemon-reload || true
  systemctl enable ea.service >/dev/null 2>&1 || true
  echo "systemd_units=ea (root=${root})"
}

ea_stop_services() {
  systemctl stop weba.service >/dev/null 2>&1 || true
  systemctl stop ea.service >/dev/null 2>&1 || true
}
