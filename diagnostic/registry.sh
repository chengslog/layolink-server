#!/usr/bin/env bash
set -euo pipefail
source ci/channel.sh
image=ghcr.io/chengslog/layolink-server
base=0ba2a9a50e62fd7324943cdd91f7467e000d42ce
expected=sha256:b7355bfa6e505ddcba20f8f4fb4723b365bdfc2bfca39713fc0907ce916f722e
test "$GITHUB_REPOSITORY" = chengslog/layolink-server
test "$GITHUB_REPOSITORY_ID" = 1506773267
test "$GITHUB_EVENT_NAME" = push
test "$GITHUB_REF" = refs/heads/chengslog/readonly-diagnostic-0ba2a9a
test "$(gh api repos/$GITHUB_REPOSITORY/commits/main --jq .sha)" = "$base"
git merge-base --is-ancestor "$base" "$GITHUB_SHA"
test -z "$(git diff --name-only "$base" "$GITHUB_SHA" -- . ':!diagnostic/' ':!.github/workflows/readonly-diagnostic.yml')"
tag="diag-v1.3.20-${GITHUB_SHA:0:12}-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
[[ "$tag" =~ ^diag-v1\.3\.20-[0-9a-f]{12}-[0-9]+-[0-9]+$ ]]
guard(){
  gh api users/chengslog/packages/container/layolink-server |
    jq -e '.name=="layolink-server" and .package_type=="container" and .visibility=="private" and
      (.repository.id==null or .repository.id==1506773267)' >/dev/null
  local listing
  listing=$(versions)
  for alias in latest v1.3.20 go go-sha-$base; do
    jq -e --arg t "$alias" --arg d "$expected" '[.[]|select(.metadata.container.tags|index($t))|.name]==[$d]' <<<"$listing" >/dev/null
    echo "$1 $alias $expected"
  done
  echo "$1 private=true"
}
guard "$1"
test -z "$(lookup_tag "$tag")"
if [[ "$1" = BEFORE ]]; then exit 0; fi
test "$1" = PREPUSH
test "$(gh api repos/$GITHUB_REPOSITORY/commits/chengslog/readonly-diagnostic-0ba2a9a --jq .sha)" = "$GITHUB_SHA"
source ci/registry-auth.sh
candidate="readonly-local:$GITHUB_SHA"
id=$(docker image inspect --format '{{.Id}}' "$candidate")
docker tag "$candidate" "$image:$tag"
docker push "$image:$tag" | tee "$RUNNER_TEMP/push.log"
digest=$(sed -nE 's/.*digest: (sha256:[a-f0-9]{64}).*/\1/p' "$RUNNER_TEMP/push.log" | tail -1)
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ && "$digest" != "$expected" ]]
for n in {1..8}; do
  if [[ "$(lookup_tag "$tag")" = "$digest" ]]; then break; fi
  sleep 3
done
test "$(lookup_tag "$tag")" = "$digest"
guard AFTER
docker image rm "$image:$tag" "$candidate"
reject_anonymous "$image:$tag"
docker pull --platform linux/amd64 "$image:$tag"
docker pull --platform linux/amd64 "$image@$digest"
for ref in "$image:$tag" "$image@$digest"; do
  docker image inspect "$ref" | jq -e --arg sha "$GITHUB_SHA" --arg id "$id" --arg d "$image@$digest" '
   .[0] | .Id==$id and .Os=="linux" and .Architecture=="amd64" and (.RepoDigests|index($d))!=null and
   .Config.Labels["org.opencontainers.image.revision"]==$sha and .Config.Entrypoint==["/check"]' >/dev/null
done
env -u GH_TOKEN -u DOCKER_CONFIG python3 diagnostic/test.py "$image@$digest"
guard FINAL
echo "VERIFIED $image:$tag $digest linux/amd64"
