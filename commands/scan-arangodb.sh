#!/usr/bin/env bash
set -euo pipefail
exec bash "$(dirname "$0")/scan-image.sh" arangodb "$@"
