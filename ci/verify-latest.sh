#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/chengslog/layolink-server
[[ "$EXPECTED_DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]]
bash ci/visibility.sh after
source ci/registry-auth.sh
source ci/channel.sh
check_channel "$EXPECTED_DIGEST"
if [[ -n "$(docker image ls --all --quiet "$image")" ]]; then
  echo "Expected a fresh runner with no local LayoLink images"
  exit 1
fi
echo "Verified empty image cache for $image"
reject_anonymous "$image:latest"
docker pull --platform linux/amd64 "$image:latest"
inspect_go "$image:latest" "$image@$EXPECTED_DIGEST"
echo "Verified clean authenticated latest pull $image@$EXPECTED_DIGEST linux/amd64"
check_channel "$EXPECTED_DIGEST"
