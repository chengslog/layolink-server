#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REPOSITORY" = chengslog/layolink-server
test "$(gh api repos/"$GITHUB_REPOSITORY" --jq .private)" = true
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
  jq -e --arg repo "$GITHUB_REPOSITORY" '.visibility == "private" and .repository.full_name == $repo and .repository.private == true' "$RUNNER_TEMP/package.json" >/dev/null || return 1
  echo "Verified private package linked to private $GITHUB_REPOSITORY"
}
for attempt in 1 2 3 4; do
  if check_package "$1"; then exit 0; fi
  sleep 3
done
exit 1
