#!/usr/bin/env bash
# Exercise the release guard entirely offline. No registry credentials.
set -euo pipefail
source ci/channel.sh
RELEASE_VERSION=v1.0.0
require_release
for invalid in v1.0.01 1.0.0 latest v1.0.0-rc1 v1.0; do
  if RELEASE_VERSION="$invalid" require_release; then exit 1; fi
done
original="sha256:$(printf '%064d' 1)"
other="sha256:$(printf '%064d' 2)"
lookup_tag() { printf '%s' "$lookup_result"; }
lookup_result=
check_version_target v1.0.0 ""
check_version_target v1.0.0 "$original"
lookup_result="$original"
check_version_target v1.0.0 "$original"
if check_version_target v1.0.0 "$other"; then exit 1; fi
if check_version_target v1.0.0 ""; then exit 1; fi
lookup_tag() { return 1; }
if check_version_target v1.0.0 "$original"; then exit 1; fi
echo 'PASS semantic versions, fixed release collision refusal and lookup failure protection'
