#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source docker/versions.env
export AGENTGATEWAY_IMAGE
if [[ "${1:-}" == "--baseline" ]]; then
  export AGENTGATEWAY_IMAGE="$AGENTGATEWAY_BASELINE_IMAGE"
elif [[ "${1:-}" == "--upstream" ]]; then
  export AGENTGATEWAY_IMAGE="$AGENTGATEWAY_UPSTREAM_IMAGE"
elif [[ "${1:-}" == "--demo" ]]; then
  :
elif [[ -n "${1:-}" ]]; then
  echo 'Usage: scripts/test_local.sh [--upstream | --baseline | --demo]' >&2
  exit 2
fi
mkdir -p .local
AGENT_PROXY_FIXTURES=$(mktemp -d "$PWD/.local/run.XXXXXX")
export AGENT_PROXY_FIXTURES
export COMPOSE_PROJECT_NAME="agent_proxy_${UID}_$$"
compose=(docker compose -f docker/compose.yaml)
cleanup() {
  result=$?
  trap - EXIT
  "${compose[@]}" logs --no-color authz gateway mock gateway_bad_ca gateway_bad_hostname gateway_authz_down gateway_client_hostname gateway_public_roots gateway_ca_init task_authz task_gateway > "$AGENT_PROXY_FIXTURES/services.log" 2>&1 || true
  if [[ -f "$AGENT_PROXY_FIXTURES/leak_markers.json" ]]; then
    "${compose[@]}" run --rm --no-deps test python scripts/check_logs.py /fixtures || { [[ $result -ne 0 ]] || result=1; }
  fi
  "${compose[@]}" down --remove-orphans --volumes >/dev/null 2>&1 || true
  echo "Local run artifacts: $AGENT_PROXY_FIXTURES"
  exit "$result"
}
trap cleanup EXIT
if [[ "${1:-}" != "--upstream" && "${1:-}" != "--baseline" ]]; then
  ./scripts/build_gateway.sh "$AGENT_PROXY_FIXTURES/gateway_image.id" "${COMPOSE_PROJECT_NAME}-gateway"
  # Use this build's immutable image ID, not a mutable tag, for all test containers.
  AGENTGATEWAY_IMAGE=$(cat "$AGENT_PROXY_FIXTURES/gateway_image.id")
  export AGENTGATEWAY_IMAGE
fi
printf 'Gateway under test: %s\n' "$AGENTGATEWAY_IMAGE"
"${compose[@]}" build authz test
"${compose[@]}" run --rm --no-deps --user "$(id -u):$(id -g)" test python scripts/prepare_local.py /fixtures
"${compose[@]}" up -d mock authz gateway gateway_bad_ca gateway_bad_hostname gateway_authz_down gateway_client_hostname gateway_public_roots
if [[ "${1:-}" == "--demo" ]]; then
  "${compose[@]}" run --rm --no-deps test python scripts/demo_client.py
else
  AGENT_PROXY_GATEWAY_CA="$(<"$AGENT_PROXY_FIXTURES/gateway-ca.json")" \
    AGENT_PROXY_SERVICE_CONFIG="$(<"$AGENT_PROXY_FIXTURES/task-service.json")" \
    "${compose[@]}" up -d task_authz task_gateway
  "${compose[@]}" run --rm --no-deps test
fi
