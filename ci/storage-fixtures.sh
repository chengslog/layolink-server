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

# Synthetic managed service-route journal upgrade, never a user deployment.
digest=sha256:8b0d00adae7640b68d449f6e26c740943aa2d0f983ba2a20ba0997f8f434a22f
test "$(lookup_tag v1.3.23)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=984e82197e1b0bb71fbb02677e911bcd07248676 RELEASE_VERSION=v1.3.23 inspect_go "$ref" "$ref"
digest=sha256:d073a4d61f050063c48a17f39616f3ccc773b877204696e19d0a626518213891
test "$(lookup_tag v1.3.24)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=d15cb33905af22a1a28013987dbc50a1cfdb89fb RELEASE_VERSION=v1.3.24 inspect_go "$ref" "$ref"

# Last release before GitHub sources. Reopen a claimed, populated instance.
digest=sha256:89f803ef95af161504aca1dc11dc875424484acb108c20bbc651750e25db7de3
test "$(lookup_tag v1.3.25)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=2ee81f11d8d1323e4a729fc8e864d49f857f30fc RELEASE_VERSION=v1.3.25 inspect_go "$ref" "$ref"
echo "PRE_FEEDS_IMAGE=$ref" >> "$GITHUB_ENV"

# Upgrade a pre-existing, manually reviewed source with no auto flag.
digest=sha256:689a1398a5cc28628eb71f3642c7bab79fea53004f2c31e4205642f67876c396
test "$(lookup_tag v1.3.26)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=ccecd7286e00f5757a4a81d742cef346933c498f RELEASE_VERSION=v1.3.26 inspect_go "$ref" "$ref"
echo "PRE_AUTO_IMAGE=$ref" >> "$GITHUB_ENV"

# Last release before the application dashboard. Use only the pinned image.
digest=sha256:c20a382e5aaac75a6f16731668b041e4a19d6bb89cc5c3a886efaaad518b248f
test "$(lookup_tag v1.3.28)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=9c15074721ce1fead8b21c32904c565cdf6180c8 RELEASE_VERSION=v1.3.28 inspect_go "$ref" "$ref"
echo "PRE_DASHBOARD_IMAGE=$ref" >> "$GITHUB_ENV"

# Last screenshot-era and pre-remote releases. Run direct upgrades and the
# documented disable -> rollback -> re-upgrade path on isolated volumes.
digest=sha256:3d0d130015afe2d5ea8ed8770089cad6e246e350efc5e1830929510e56d75934
test "$(lookup_tag v1.3.35)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=1a23aa138340c901966b63b0824248371a41c25c RELEASE_VERSION=v1.3.35 inspect_go "$ref" "$ref"
echo "PRE_REMOTE_35=$ref" >> "$GITHUB_ENV"
digest=sha256:35bd83efcbdb260fb2a9b3a4b6dbe8f1fd818406361efff76447e4b971ff0903
test "$(lookup_tag v1.3.37)" = "$digest"
ref="ghcr.io/chengslog/layolink-server@$digest"
docker pull --platform linux/amd64 "$ref"
IMAGE_REVISION=ca0ee5f2a13fb97bf9962ef1582d4f9c1e587a2b RELEASE_VERSION=v1.3.37 inspect_go "$ref" "$ref"
echo "PRE_REMOTE_37=$ref" >> "$GITHUB_ENV"
