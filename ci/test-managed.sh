#!/usr/bin/env bash
# CI-only provider simulation. The second image never receives a registry
# name, credentials, host ports or external connectivity and is never pushed.
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test -z "${GH_TOKEN:-}"
test -z "${DOCKER_CONFIG:-}"
test "$GITHUB_REPOSITORY" = chengslog/layolink-server
test "${SIMULATED_UG_IMAGE}" = "local/layolink-namespace-fixture:$GITHUB_SHA"
tmp=$(mktemp -d)
git archive HEAD | tar -xf - -C "$tmp"
python3 ci/managed_translate.py "$tmp"
docker build --platform linux/amd64 --provenance=false --build-arg "REVISION=$GITHUB_SHA" --build-arg "RELEASE_VERSION=$RELEASE_VERSION" -t "$SIMULATED_UG_IMAGE" "$tmp"
python3 -B -u ci/managed_routes.py
python3 -B -u ci/managed_routes.py --ready-outputs
python3 -u ci/phase_check.py
python3 -u ci/managed_outputs_check.py
python3 -u ci/managed_check.py
