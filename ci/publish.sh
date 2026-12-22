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
original=$(docker image inspect --format '{{.Id}}' "$tag")
push_image "$tag"
published="$digest"
bash ci/visibility.sh after
anon="$RUNNER_TEMP/anonymous"
mkdir -m 700 "$anon"
if docker --config "$anon" pull "$image@$published" > "$RUNNER_TEMP/anonymous.log" 2>&1; then
  echo 'Unexpected anonymous access'
  exit 1
fi
grep -Eiq 'denied|unauthorized|forbidden' "$RUNNER_TEMP/anonymous.log"
echo 'Anonymous pull denied'
docker image rm "$tag"
docker pull "$image@$published"
test "$(docker image inspect --format '{{.Id}}' "$image@$published")" = "$original"
source_url=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$image@$published")
test "$source_url" = "https://github.com/$GITHUB_REPOSITORY"
echo "Repo-scoped push and digest pull passed, source=$source_url"
LAYOLINK_IMAGE="$image@$published" bash ci/check-image.sh
bash ci/visibility.sh after
docker tag "$image@$published" "$image:latest"
push_image "$image:latest"
test "$published" = "$digest"
bash ci/visibility.sh after
echo "Verified $image@$published"
{
  echo '### Linux amd64 · private GHCR'
  echo "- $tag"
  echo "- $image:latest"
  echo "- $image@$published"
  echo '- Package private, repository access and source verified, anonymous pull denied, authenticated digest and Compose restart passed.'
} >> "$GITHUB_STEP_SUMMARY"
