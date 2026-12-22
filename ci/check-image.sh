#!/usr/bin/env bash
set -euo pipefail
: "${LAYOLINK_IMAGE:?image required}"
export COMPOSE_PROJECT_NAME="layolink-test-${GITHUB_RUN_ID:-local}-$$"
export HOST_PORT=0 BIND_IP=127.0.0.1
file=compose.yaml
if [[ "$LAYOLINK_IMAGE" = layolink-server:handoff-local ]]; then file=compose.local.yaml; fi
dc() { docker compose -f "$file" "$@"; }
trap 'dc down -v --remove-orphans' EXIT
test "$(docker image inspect "$LAYOLINK_IMAGE" --format '{{.Os}}/{{.Architecture}} {{.Config.User}}')" = "linux/amd64 node"
dc config --quiet
dc up -d --no-build --pull never --wait --wait-timeout 90
first=$(dc ps -q sync)
curl -fsS --retry 3 "http://$(dc port sync 8787)/health" | grep -F '"ok":true'
for module in server.mjs exchange.mjs handoff.mjs; do
  test "$(sha256sum "$module" | cut -d' ' -f1)" = "$(dc exec -T sync sha256sum "$module" | cut -d' ' -f1)"
done
echo 'PASS runtime module checksums'
dc exec -T -e SMOKE_STAGE=seed sync node --input-type=module < smoke.mjs
dc kill -s SIGKILL sync
dc rm -sf sync
dc up -d --no-build --pull never --wait --wait-timeout 90
test "$(dc ps -q sync)" != "$first"
dc exec -T -e SMOKE_STAGE=restart sync node --input-type=module < smoke.mjs
