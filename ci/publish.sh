#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/chengslog/layolink-server
tag="$image:go-sha-$GITHUB_SHA"
test "$LAYOLINK_IMAGE" = "$tag"
bash ci/visibility.sh after
source ci/registry-auth.sh
source ci/channel.sh
push_image() {
  docker push "$1" | tee "$RUNNER_TEMP/push.log"
  digest=$(sed -nE 's/.*digest: (sha256:[a-f0-9]{64}).*/\1/p' "$RUNNER_TEMP/push.log" | tail -1)
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
}

echo 'Package inventory before promotion'
inventory
original=$(docker image inspect --format '{{.Id}}' "$tag")
fixed=$(versions | jq -r --arg tag "go-sha-$GITHUB_SHA" '.[]|select(.metadata.container.tags|index($tag))|.name')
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
env -u GH_TOKEN -u DOCKER_CONFIG python ci/package.py dist
(cd dist && sha256sum -c SHA256SUMS)
for file in dist/compose*.yaml; do
  ref="$image:latest"
  if [[ "$file" == dist/compose.pinned.yaml ]]; then ref="$LAYOLINK_IMAGE"; fi
  docker compose -p ll-verify -f "$file" config --format json | jq -e --arg ref "$ref" \
    '(.services|keys) == ["layolink"] and .services.layolink.image == $ref and .services.layolink.build == null'
done
for alias in go latest; do
  bash ci/visibility.sh after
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
  echo "- $tag, $image:go and $image:latest"
  echo "- $LAYOLINK_IMAGE"
  echo '- Verified private package, anonymous rejection, authenticated pull, isolated Compose and browser checks.'
} >> "$GITHUB_STEP_SUMMARY"
