#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
source ci/registry-auth.sh
source ci/channel.sh
digest=sha256:fd5cff89daef21cfbc9a25edb869d0291a6076f45bae558ad69e8b855fc62e1c
test "$(lookup_tag v1.3.19)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=9cea7371d7eb317e5874936d7d3491d308a3b902 RELEASE_VERSION=v1.3.19 inspect_go "$ref" "$ref"
echo "UPGRADE_IMAGE=$ref" >> "$GITHUB_ENV"
digest=sha256:b7355bfa6e505ddcba20f8f4fb4723b365bdfc2bfca39713fc0907ce916f722e
test "$(lookup_tag v1.3.20)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=0ba2a9a50e62fd7324943cdd91f7467e000d42ce RELEASE_VERSION=v1.3.20 inspect_go "$ref" "$ref"
echo "PRE_ACL_IMAGE=$ref" >> "$GITHUB_ENV"
digest=sha256:b3c86b7e8651723e8d28e37a532782be4814a31bdd84837e5e0206823523a888
test "$(lookup_tag v1.3.21)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=9b3865af40bed45cdc86dfed18b20c424e1d6442 RELEASE_VERSION=v1.3.21 inspect_go "$ref" "$ref"
echo "ACL_IMAGE=$ref" >> "$GITHUB_ENV"
