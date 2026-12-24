#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REPOSITORY" = chengslog/layolink-server
test "$GITHUB_REPOSITORY_ID" = 1506773267
test "$GITHUB_REF" = refs/heads/main
case "$GITHUB_EVENT_NAME" in push|workflow_dispatch) ;; *) exit 1 ;; esac
test "$(gh api repos/"$GITHUB_REPOSITORY" --jq .id)" = "$GITHUB_REPOSITORY_ID"
test "$(gh api repos/"$GITHUB_REPOSITORY"/commits/main --jq .sha)" = "$GITHUB_SHA"
url=https://api.github.com/users/chengslog/packages/container/layolink-server
# No registry credentials on the anonymous request. Fail closed on unexpected errors.
denied=$(curl -sS -o /dev/null -w '%{http_code}' 'https://ghcr.io/token?service=ghcr.io&scope=repository:chengslog/layolink-server:pull')
[[ "$denied" = 401 || "$denied" = 403 ]]
echo "Anonymous GHCR pull authorization denied ($denied)"
check_package() {
  local code
  code=$(curl -sS -o "$RUNNER_TEMP/package.json" -w '%{http_code}' -H "Authorization: Bearer $GH_TOKEN" "$url")
  if [[ "$code" = 404 && "$1" = before ]]; then
    echo 'No existing package visible to this repository'
    return 0
  fi
  [[ "$code" = 200 ]] || { echo "Package API status $code"; return 1; }
  jq -c '{name,visibility,repository:.repository.full_name,repository_id:.repository.id,html_url}' "$RUNNER_TEMP/package.json"
  # User package responses may omit repository metadata. Verify the repo separately
  # above, reject conflicting links, and require a repository-scoped push and pull.
  jq -e --arg repo "$GITHUB_REPOSITORY" --arg id "$GITHUB_REPOSITORY_ID" '
    .visibility == "private" and .name == "layolink-server" and .package_type == "container"
    and (.repository.full_name == null or .repository.full_name == $repo)
    and (.repository.id == null or (.repository.id|tostring) == $id)
  ' "$RUNNER_TEMP/package.json" >/dev/null || return 1
  echo "Verified private GHCR package and trusted repository $GITHUB_REPOSITORY"
}
for attempt in 1 2 3 4; do
  if check_package "$1"; then exit 0; fi
  sleep 3
done
exit 1
