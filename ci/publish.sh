#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/chengslog/layolink-server
tag="$image:go-sha-$GITHUB_SHA"
test "$LAYOLINK_IMAGE" = "$tag"
bash ci/visibility.sh after
source ci/registry-auth.sh
source ci/channel.sh
require_release
test "$RELEASE_VERSION" = "$(python3 ci/version.py)"
push_image() {
  docker push "$1" | tee "$RUNNER_TEMP/push.log"
  digest=$(sed -nE 's/.*digest: (sha256:[a-f0-9]{64}).*/\1/p' "$RUNNER_TEMP/push.log" | tail -1)
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
}

echo 'Package inventory before promotion'
inventory
original=$(docker image inspect --format '{{.Id}}' "$tag")
fixed=$(lookup_tag "go-sha-$GITHUB_SHA")
if [[ -n "${RESTORED_DIGEST:-}" ]]; then
  test "$fixed" = "$RESTORED_DIGEST"
fi
check_version_target "$RELEASE_VERSION" "$fixed"
if [[ -z "$fixed" ]]; then
  push_image "$tag"
else
  # Manual reruns must not retarget an existing fixed version.
  [[ "$fixed" =~ ^sha256:[a-f0-9]{64}$ ]]
  digest="$fixed"
  echo "Reusing fixed $tag at $digest"
fi
export LAYOLINK_IMAGE="$image@$digest"
bash ci/visibility.sh after
reject_anonymous "$LAYOLINK_IMAGE"
docker image rm "$tag"
docker pull "$LAYOLINK_IMAGE"
if [[ -z "$fixed" ]]; then
  test "$(docker image inspect --format '{{.Id}}' "$LAYOLINK_IMAGE")" = "$original"
fi
inspect_go "$LAYOLINK_IMAGE" "$LAYOLINK_IMAGE"
echo "Verified $tag $LAYOLINK_IMAGE"
env -u GH_TOKEN -u DOCKER_CONFIG python ci/container.py
# Test the real digest with fresh synthetic binds before assigning any stable tag.
env -u GH_TOKEN -u DOCKER_CONFIG python ci/managed_check.py --native
# Reopen the pinned service journals with the actual pulled digest before promotion.
env -u GH_TOKEN -u DOCKER_CONFIG python -B -u ci/managed_routes.py
# Exercise all forwarding tiers on this pulled digest before promotion.
env -u GH_TOKEN -u DOCKER_CONFIG python -B -u ci/port_tiers.py
env -u GH_TOKEN -u DOCKER_CONFIG python ci/package.py dist
(cd dist && sha256sum -c SHA256SUMS)
for file in dist/compose*.yaml; do
  ref="$image:$RELEASE_VERSION"
  if [[ "$file" == dist/compose.latest.yaml ]]; then ref="$image:latest"; fi
  if [[ "$file" == dist/compose.pinned.yaml ]]; then ref="$LAYOLINK_IMAGE"; fi
  docker compose -p ll-verify -f "$file" config --format json | jq -e --arg ref "$ref" \
    '(.services|keys) == ["directory-init","layolink"] and all(.services[]; .image == $ref and .build == null)'
done
for alias in "$RELEASE_VERSION" go latest; do
  bash ci/visibility.sh after
  if [[ "$alias" == "$RELEASE_VERSION" ]]; then
    check_version_target "$alias" "$digest"
  fi
  docker tag "$LAYOLINK_IMAGE" "$image:$alias"
  push_image "$image:$alias"
  test "$image@$digest" = "$LAYOLINK_IMAGE"
  echo "Promoted $image:$alias $LAYOLINK_IMAGE"
done
bash ci/visibility.sh after
check_channel "$digest"
echo 'Package inventory after promotion'
inventory
echo "digest=$digest" >> "$GITHUB_OUTPUT"
{
  echo '### One Linux amd64 container · private GHCR'
  echo "- $image:$RELEASE_VERSION, $tag, $image:go and $image:latest"
  echo "- $LAYOLINK_IMAGE"
  echo '- Verified private package, anonymous rejection, authenticated pull, isolated Compose and browser checks.'
} >> "$GITHUB_STEP_SUMMARY"
