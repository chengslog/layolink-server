#!/usr/bin/env bash
set -euo pipefail
export COMPOSE_PROJECT_NAME="layolink-https-${GITHUB_RUN_ID:-local}-$$"
export TLS_DOMAIN=sync.example.test ALIDNS_ZONE=example.test ACCEPT_LE_TOS=yes
export TEST_SCRIPT="$PWD/issuer/test_https.py"
dir=$(mktemp -d)
bash ci/bundle.sh "$dir"
mkdir "$dir/secrets"
printf 'dummy\nfake\n' > "$dir/secrets/alidns"
chmod 400 "$dir/secrets/alidns"
sudo chown 1000:1000 "$dir/secrets/alidns"
docker compose -f "$dir/compose.yaml" config --format json | jq -e '
  (.services.sync.ports | length == 1 and .[0].host_ip == "::" and .[0].published == "18443" and .[0].target == 8443)
  and (.services.issuer.ports == null) and (.services.sync.secrets == null)'
dc() { docker compose -f "$dir/compose.yaml" -f ci/no-ports.yaml -f ci/isolated.yaml "$@"; }
trap 'dc logs --tail=30; dc down -v' EXIT
dc config --format json | jq -e '(.services.sync.ports // [] | length == 0) and .networks.default.internal'
dc up --pull never --no-build -d issuer
await_file() {
  for i in {1..65}; do
    if dc exec -T issuer test -f "$1"; then return; fi
    sleep 1
  done
  return 1
}
await_file /tls/test-ca.pem
dc up --pull never --no-build --no-deps -d sync
dc exec -T issuer touch /state/start
await_file /state/done
dc exec -T sync node tls.mjs probe
dc exec -T sync sh -ec 'test ! -e /run/secrets/alidns; test ! -w /tls; test ! -e /state/account.pem'
dc exec -T -e SMOKE_STAGE=seed -e SMOKE_TLS=1 sync node --input-type=module < smoke.mjs
dc restart sync
for i in {1..20}; do
  if dc exec -T sync node tls.mjs probe; then break; fi
  sleep 1
done
dc exec -T -e SMOKE_STAGE=restart -e SMOKE_TLS=1 sync node --input-type=module < smoke.mjs
echo 'PASS HTTPS Compose persistence and authentication'
