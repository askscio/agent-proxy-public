#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source docker/versions.env
if [[ $# -gt 2 ]]; then
  echo 'Usage: scripts/build_gateway.sh [image-id-file [image-tag]]' >&2
  exit 2
fi
output_args=()
if [[ $# -ge 1 ]]; then
  output_args=(--iidfile "$1")
fi
# Docker caches the pinned source/dependency build; a changed patch invalidates it.
docker build "${output_args[@]}" \
  --build-arg "CARGO_BUILD_JOBS=${AGENT_PROXY_BUILD_JOBS:-4}" \
  -f docker/Dockerfile.gateway \
  -t "${2:-$AGENTGATEWAY_IMAGE}" .
