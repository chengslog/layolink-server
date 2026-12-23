#!/usr/bin/env bash
set -euo pipefail
: "${LAYOLINK_IMAGE:?tested image required}" "${LEGACY_DIR:?baseline required}"
export COMPOSE_PROJECT_NAME="layolink-upgrade-${GITHUB_RUN_ID:-local}-$$"
export HOST_PORT=0 BIND_IP=127.0.0.1
dc() { docker compose -f compose.legacy.yaml -f ci/no-ports.yaml "$@"; }
trap 'dc down -v --remove-orphans' EXIT
new="$LAYOLINK_IMAGE"
export LAYOLINK_IMAGE=layolink-legacy:272f2e9
docker build --platform linux/amd64 --provenance=false -t "$LAYOLINK_IMAGE" "$LEGACY_DIR"
dc up -d --pull never --wait --wait-timeout 90
dc exec -T -e SMOKE_STAGE=seed sync node --input-type=module < "$LEGACY_DIR/smoke.mjs"
dc exec -T -e UPGRADE_STAGE=old sync node --input-type=module < ci/upgrade.mjs
volume() { docker inspect "$(dc ps -q sync)" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}'; }
v=$(volume)
test -n "$v"
dc stop
export LAYOLINK_IMAGE="$new"
dc up -d --force-recreate --pull never --wait --wait-timeout 90
test "$(volume)" = "$v"
dc exec -T -e UPGRADE_STAGE=new sync node --input-type=module < ci/upgrade.mjs
