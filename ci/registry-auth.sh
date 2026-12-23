#!/usr/bin/env bash
set -euo pipefail
: "${GH_TOKEN:?}" "${RUNNER_TEMP:?}"
# Docker gets credentials from the process environment, never docker login or a saved auth entry.
export DOCKER_CONFIG="$RUNNER_TEMP/registry-config-$GITHUB_JOB"
mkdir -m 700 "$DOCKER_CONFIG"
export PATH="$DOCKER_CONFIG:$PATH"
printf '%s\n' '{"credHelpers":{"ghcr.io":"layolink"}}' > "$DOCKER_CONFIG/config.json"
cat > "$DOCKER_CONFIG/docker-credential-layolink" <<'HELPER'
#!/usr/bin/env bash
set -eu
test "$1" = get
read -r registry || test -n "$registry"
test "$registry" = ghcr.io
jq -nc '{Username:env.GITHUB_ACTOR,Secret:env.GH_TOKEN}'
HELPER
chmod 700 "$DOCKER_CONFIG/docker-credential-layolink"
