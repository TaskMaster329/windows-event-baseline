#!/usr/bin/env bash
# Build an air-gapped WEBA .deb (amd64) with preloaded container images.
#
# Run on a networked Linux host (or CI) that has Docker + docker compose:
#   ./scripts/build-offline-deb.sh
#
# Optional:
#   WEBA_BUNDLE_DOCKER=1          # also download Docker Engine .debs into the package
#   WEBA_DOCKER_DISTRO=ubuntu     # ubuntu|debian (default ubuntu)
#   WEBA_DOCKER_CODENAME=jammy    # jammy|noble|bookworm|…
#   WEBA_OUT_DIR=dist             # output directory
#
# Result: dist/weba_<version>_amd64.deb  (package name kept for upgrade continuity)
# Install on air-gap host:  sudo dpkg -i weba_*.deb  → lands in /opt/ea
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="$(tr -d '[:space:]' < VERSION)"
[[ -n "$VERSION" ]] || { echo "VERSION file empty" >&2; exit 1; }

OUT_DIR="${WEBA_OUT_DIR:-$ROOT/dist}"
ARCH="amd64"
PKG_NAME="weba_${VERSION}_${ARCH}.deb"
BUNDLE_DOCKER="${WEBA_BUNDLE_DOCKER:-0}"
DOCKER_DISTRO="${WEBA_DOCKER_DISTRO:-ubuntu}"
DOCKER_CODENAME="${WEBA_DOCKER_CODENAME:-jammy}"
APP_ROOT="opt/ea"

need() { command -v "$1" >/dev/null 2>&1 || { echo "need $1" >&2; exit 1; }; }
need docker
need gzip
need tar
need awk
docker compose version >/dev/null

STAGE="$(mktemp -d /tmp/weba-deb.XXXXXX)"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

echo "==> Staging tree in ${STAGE} (/${APP_ROOT})"
mkdir -p "$STAGE/DEBIAN" "$STAGE/${APP_ROOT}" "$STAGE/${APP_ROOT}/offline/images"

# Copy application (no secrets, no runtime data, no git history).
tar -C "$ROOT" \
  --exclude='.git' \
  --exclude='node_modules' \
  --exclude='frontend/node_modules' \
  --exclude='frontend/dist' \
  --exclude='**/__pycache__' \
  --exclude='**/*.pyc' \
  --exclude='.venv' \
  --exclude='venv' \
  --exclude='dist' \
  --exclude='offline' \
  --exclude='data/*' \
  --exclude='backups/*' \
  --exclude='deploy/.env' \
  --exclude='configs/backend.env' \
  --exclude='deploy/certs/*.crt' \
  --exclude='deploy/certs/*.key' \
  --exclude='deploy/certs/*.pem' \
  --exclude='*.deb' \
  --exclude='_releases_backup.json' \
  --exclude='_rel_body.md' \
  -cf - . | tar -C "$STAGE/${APP_ROOT}" -xf -

mkdir -p "$STAGE/${APP_ROOT}/data" "$STAGE/${APP_ROOT}/backups" "$STAGE/${APP_ROOT}/deploy/certs"
# Keep .gitkeep markers
touch "$STAGE/${APP_ROOT}/data/.gitkeep" "$STAGE/${APP_ROOT}/backups/.gitkeep"
echo "$VERSION" > "$STAGE/${APP_ROOT}/VERSION"
touch "$STAGE/${APP_ROOT}/offline/.airgap"
chmod 0755 "$STAGE/${APP_ROOT}/scripts/"*.sh 2>/dev/null || true
echo "==> Preparing deploy/.env for image build (temp)"
TMP_ENV="$(mktemp)"
cp "$ROOT/deploy/.env.example" "$TMP_ENV"
sed -i "s|^APP_VERSION=.*|APP_VERSION=${VERSION}|" "$TMP_ENV"
grep -q '^POSTGRES_PASSWORD=.' "$TMP_ENV" || sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=build-only|" "$TMP_ENV"
# Ensure non-empty required password
sed -i "s|^POSTGRES_PASSWORD=$|POSTGRES_PASSWORD=build-only|" "$TMP_ENV"
sed -i "s|^POSTGRES_PASSWORD=change-me$|POSTGRES_PASSWORD=build-only|" "$TMP_ENV"

echo "==> Building WEBA images (api + frontend) tag=${VERSION}"
(
  cd "$ROOT/deploy"
  docker compose --env-file "$TMP_ENV" build api frontend
)
rm -f "$TMP_ENV"

API_IMAGE="weba-api:${VERSION}"
FE_IMAGE="weba-frontend:${VERSION}"
PG_IMAGE="postgres:16-alpine"
NGX_IMAGE="nginx:1.27-alpine"

echo "==> Pulling base images"
docker pull "$PG_IMAGE"
docker pull "$NGX_IMAGE"

# Verify local tags exist (compose tags as API_IMAGE:APP_VERSION)
if ! docker image inspect "$API_IMAGE" >/dev/null 2>&1; then
  # compose may have used project prefix — find by reference
  echo "looking up built api image…"
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'weba-api' || true
  docker tag "$(docker images -q --filter "reference=weba-api*" | head -n1)" "$API_IMAGE" 2>/dev/null \
    || { echo "missing $API_IMAGE" >&2; exit 1; }
fi
if ! docker image inspect "$FE_IMAGE" >/dev/null 2>&1; then
  docker tag "$(docker images -q --filter "reference=weba-frontend*" | head -n1)" "$FE_IMAGE" 2>/dev/null \
    || { echo "missing $FE_IMAGE" >&2; exit 1; }
fi

echo "==> Saving images → offline/images/weba-stack-${VERSION}.tar.gz"
docker save "$API_IMAGE" "$FE_IMAGE" "$PG_IMAGE" "$NGX_IMAGE" \
  | gzip -1 > "$STAGE/${APP_ROOT}/offline/images/weba-stack-${VERSION}.tar.gz"

# Manifest for operators
{
  echo "version=${VERSION}"
  echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "images=${API_IMAGE} ${FE_IMAGE} ${PG_IMAGE} ${NGX_IMAGE}"
  echo "airgap=1"
  echo "bundle_docker=${BUNDLE_DOCKER}"
  echo "install_dir=/${APP_ROOT}"
} > "$STAGE/${APP_ROOT}/offline/MANIFEST.txt"

if [[ "$BUNDLE_DOCKER" == "1" ]]; then
  echo "==> Downloading Docker Engine .debs (${DOCKER_DISTRO}/${DOCKER_CODENAME})"
  need curl
  debdir="$STAGE/${APP_ROOT}/offline/docker-debs"
  mkdir -p "$debdir"
  # Resolve package pool via Docker apt repo (download.docker.com)
  # We fetch a fixed set of package names; versions resolve via Packages index.
  base="https://download.docker.com/linux/${DOCKER_DISTRO}/dists/${DOCKER_CODENAME}/stable/binary-amd64"
  idx="$(mktemp)"
  curl -fsSL "${base}/Packages" -o "$idx"
  download_pkg() {
    local name="$1"
    local path ver
    # last matching package stanza
    ver="$(awk -v n="$name" '
      $1=="Package:" && $2==n {p=1; ver=""}
      p && $1=="Version:" {ver=$2}
      p && $1=="Filename:" {print ver "\t" $2; p=0}
    ' "$idx" | tail -n1)"
    [[ -n "$ver" ]] || { echo "package not found in index: $name" >&2; exit 1; }
    path="$(echo "$ver" | cut -f2)"
    local url="https://download.docker.com/linux/${DOCKER_DISTRO}/${path}"
    echo "  - $name ($(echo "$ver" | cut -f1))"
    curl -fsSL "$url" -o "$debdir/$(basename "$path")"
  }
  download_pkg containerd.io
  download_pkg docker-ce-cli
  download_pkg docker-ce
  download_pkg docker-buildx-plugin
  download_pkg docker-compose-plugin
  rm -f "$idx"
  # Also pull common deps that apt would fetch (libseccomp2 usually present)
  echo "bundled $(ls -1 "$debdir" | wc -l) docker .deb files"
fi

echo "==> Writing DEBIAN metadata"
cp "$ROOT/packaging/deb/DEBIAN/postinst" "$STAGE/DEBIAN/postinst"
cp "$ROOT/packaging/deb/DEBIAN/prerm" "$STAGE/DEBIAN/prerm"
cp "$ROOT/packaging/deb/DEBIAN/postrm" "$STAGE/DEBIAN/postrm"
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"
sed "s/__VERSION__/${VERSION}/g" "$ROOT/packaging/deb/DEBIAN/control.in" > "$STAGE/DEBIAN/control"

# Installed-Size in KiB
size_kb="$(du -sk "$STAGE/opt" | awk '{print $1}')"
echo "Installed-Size: ${size_kb}" >> "$STAGE/DEBIAN/control"

# conffiles — none forced; .env generated at configure time

mkdir -p "$OUT_DIR"
OUT_PATH="${OUT_DIR}/${PKG_NAME}"
echo "==> Building ${OUT_PATH}"
# Prefer dpkg-deb; fall back to dockerized dpkg if host lacks it
if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --root-owner-group --build "$STAGE" "$OUT_PATH"
else
  echo "dpkg-deb not found — using docker.io/library/debian:bookworm-slim"
  docker run --rm -v "$STAGE:/stage:ro" -v "$OUT_DIR:/out" debian:bookworm-slim \
    bash -lc "apt-get update -qq && apt-get install -y -qq dpkg-dev >/dev/null && dpkg-deb --root-owner-group --build /stage /out/${PKG_NAME}"
fi

ls -lh "$OUT_PATH"
echo
echo "Air-gap install:"
echo "  1. Copy ${OUT_PATH} to the isolated host"
echo "  2. sudo dpkg -i $(basename "$OUT_PATH")"
echo "  3. Open https://<host>:443/  (self-signed) and use printed admin credentials"
echo
if [[ "$BUNDLE_DOCKER" != "1" ]]; then
  echo "Note: this package expects Docker Engine already present."
  echo "      Rebuild with WEBA_BUNDLE_DOCKER=1 to embed Docker .debs."
fi
