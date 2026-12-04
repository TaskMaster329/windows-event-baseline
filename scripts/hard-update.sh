#!/usr/bin/env bash
# Convenience wrapper: force hard update (dirty tree / stuck apply / no-cache rebuild).
# Usage:
#   sudo /opt/weba/scripts/hard-update.sh
#   sudo /opt/weba/scripts/hard-update.sh v1.1.6
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec bash "${ROOT}/scripts/manual-update.sh" --hard "$@"
