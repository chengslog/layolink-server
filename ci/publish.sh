#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/chengslog/layolink-server
tag="$image:sha-$GITHUB_SHA"
test "$LAYOLINK_IMAGE" = "$tag"
bash ci/visibility.sh before
# Docker gets credentials from the process environment, never docker login or a saved auth entry.
export DOCKER_CONFIG="$RUNNER_TEMP/registry-config"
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
push_image() {
  docker push "$1" | tee "$RUNNER_TEMP/push.log"
  digest=$(sed -nE 's/.*digest: (sha256:[a-f0-9]{64}).*/\1/p' "$RUNNER_TEMP/push.log" | tail -1)
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
}
test "$ISSUER_IMAGE" = "$image:issuer-sha-$GITHUB_SHA"
anon="$RUNNER_TEMP/anonymous"
mkdir -m 700 "$anon"
publish_candidate() {
  local candidate="$1" original ref
  original=$(docker image inspect --format '{{.Id}}' "$candidate")
  bash ci/visibility.sh after
  push_image "$candidate"
  ref="$image@$digest"
  bash ci/visibility.sh after
  if docker --config "$anon" pull "$ref" > "$RUNNER_TEMP/anonymous.log" 2>&1; then
    echo 'Unexpected anonymous access'
    exit 1
  fi
  grep -Eiq 'denied|unauthorized|forbidden' "$RUNNER_TEMP/anonymous.log"
  echo "Anonymous pull denied for $candidate"
  docker image rm "$candidate"
  docker pull "$ref"
  test "$(docker image inspect --format '{{.Id}}' "$ref")" = "$original"
  test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ref")" = linux/amd64
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$ref")" = "https://github.com/$GITHUB_REPOSITORY"
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$ref")" = "$GITHUB_SHA"
  echo "Verified $candidate $ref"
}
publish_candidate "$tag"
export LAYOLINK_IMAGE="$image@$digest"
publish_candidate "$ISSUER_IMAGE"
export ISSUER_IMAGE="$image@$digest"
test "$LAYOLINK_IMAGE" != "$ISSUER_IMAGE"
bash ci/check-image.sh
bash ci/https.sh
bash ci/bundle.sh dist
test "$(grep -Ec 'image: ghcr.io/chengslog/layolink-server@sha256:[a-f0-9]{64}$' dist/compose.yaml)" = 2
promote() {
  bash ci/visibility.sh after
  docker tag "$1" "$image:$2"
  push_image "$image:$2"
  test "$image@$digest" = "$1"
}
promote "$ISSUER_IMAGE" issuer
promote "$LAYOLINK_IMAGE" latest
bash ci/visibility.sh after
{
  echo '### Linux amd64 · private GHCR'
  echo "- $tag (latest) $LAYOLINK_IMAGE"
  echo "- $image:issuer-sha-$GITHUB_SHA (issuer) $ISSUER_IMAGE"
  echo '- Private package, anonymous pull denied, authenticated digest pulls, isolated TLS and Compose restart passed.'
} >> "$GITHUB_STEP_SUMMARY"
