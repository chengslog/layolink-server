#!/usr/bin/env bash
set -euo pipefail
versions() {
  gh api --paginate --slurp 'users/chengslog/packages/container/layolink-server/versions?per_page=100' | jq -c 'add'
}
inventory() {
  versions | jq -c '.[]|{id,digest:.name,tags:(.metadata.container.tags|sort)}'
}
check_channel() {
  local digest="$1" fixed="go-sha-$GITHUB_SHA" list
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
  for attempt in 1 2 3 4 5 6; do
    list=$(versions)
    if jq -e --arg digest "$digest" --arg fixed "$fixed" '
      . as $all | ["latest","go",$fixed] | all(. as $tag |
      [$all[] | select(.metadata.container.tags|index($tag)) | .name] == [$digest])
    ' <<<"$list" >/dev/null; then
      echo "Verified channel latest = go = $fixed = $digest"
      return 0
    fi
    sleep 3
  done
  echo "GHCR tags did not converge to the verified digest"
  return 1
}
reject_anonymous() {
  local anon
  anon=$(mktemp -d)
  if docker --config "$anon" pull "$1" > "$anon/rejected.log" 2>&1; then
    echo 'Unexpected anonymous access'
    return 1
  fi
  grep -Eiq 'denied|unauthorized|forbidden' "$anon/rejected.log"
  echo "Anonymous pull denied for $1"
}
inspect_go() {
  docker image inspect "$1" | jq -e --arg ref "$2" --arg sha "$GITHUB_SHA" '
    .[0] | (.RepoDigests|index($ref)) != null and .Os == "linux" and .Architecture == "amd64"
    and .Config.User == "1000:1000" and .Config.Entrypoint == ["/layolink"]
    and .Config.Labels["org.opencontainers.image.source"] == "https://github.com/chengslog/layolink-server"
    and .Config.Labels["org.opencontainers.image.revision"] == $sha
  ' >/dev/null
}
