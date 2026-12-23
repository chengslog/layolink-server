#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/chengslog/layolink-server
tag="$image:go-sha-$GITHUB_SHA"
test "$LAYOLINK_IMAGE" = "$tag"
bash ci/visibility.sh after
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
# Require both supported Node/Python tags to remain pinned to the last dual release.
legacy_tags() {
  gh api --paginate 'users/chengslog/packages/container/layolink-server/versions?per_page=100' \
    --jq '.[] | .name as $digest | .metadata.container.tags[] | select(. == "latest" or . == "issuer") | . + " " + $digest' \
    | sort > "$RUNNER_TEMP/legacy-tags"
  diff -u - "$RUNNER_TEMP/legacy-tags" <<'EXPECTED'
issuer sha256:bfdac87f3f72a5738eefecfba0c192c0d260ced24d50f8f42a193e73f683dc52
latest sha256:13441425d177d3ef30c20bf1f9233a60cad72ee8f7921cf29b299d91e06229e0
EXPECTED
  echo 'Preserved legacy latest and issuer digests'
}
legacy_tags
anon="$RUNNER_TEMP/anonymous"
mkdir -m 700 "$anon"
original=$(docker image inspect --format '{{.Id}}' "$tag")
push_image "$tag"
export LAYOLINK_IMAGE="$image@$digest"
bash ci/visibility.sh after
if docker --config "$anon" pull "$LAYOLINK_IMAGE" > "$RUNNER_TEMP/anonymous.log" 2>&1; then
  echo 'Unexpected anonymous access'
  exit 1
fi
grep -Eiq 'denied|unauthorized|forbidden' "$RUNNER_TEMP/anonymous.log"
echo "Anonymous pull denied for $tag"
docker image rm "$tag"
docker pull "$LAYOLINK_IMAGE"
test "$(docker image inspect --format '{{.Id}}' "$LAYOLINK_IMAGE")" = "$original"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$LAYOLINK_IMAGE")" = linux/amd64
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$LAYOLINK_IMAGE")" = "https://github.com/$GITHUB_REPOSITORY"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$LAYOLINK_IMAGE")" = "$GITHUB_SHA"
echo "Verified $tag $LAYOLINK_IMAGE"
env -u GH_TOKEN -u DOCKER_CONFIG python ci/container.py
env -u GH_TOKEN -u DOCKER_CONFIG python ci/package.py dist
(cd dist && sha256sum -c SHA256SUMS)
for file in dist/compose*.yaml; do
  docker compose -p ll-verify -f "$file" config --format json | jq -e --arg ref "$LAYOLINK_IMAGE" \
    '(.services|keys) == ["layolink"] and .services.layolink.image == $ref and .services.layolink.build == null'
done
bash ci/visibility.sh after
legacy_tags
docker tag "$LAYOLINK_IMAGE" "$image:go"
push_image "$image:go"
test "$image@$digest" = "$LAYOLINK_IMAGE"
bash ci/visibility.sh after
legacy_tags
echo "Promoted $image:go $LAYOLINK_IMAGE"
{
  echo '### One Linux amd64 container · private GHCR'
  echo "- $tag and $image:go"
  echo "- $LAYOLINK_IMAGE"
  echo '- Legacy latest and issuer unchanged. Private visibility, anonymous rejection, authenticated pull, isolated Compose and browser checks passed.'
} >> "$GITHUB_STEP_SUMMARY"
