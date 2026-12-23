#!/usr/bin/env bash
set -euo pipefail
out="${1:?output directory}"
mkdir -p "$out"
sed -e "s|^    build: ./issuer$|    image: ${ISSUER_IMAGE:?}|" \
    -e "s|^    build:$|    image: ${LAYOLINK_IMAGE:?}|" \
    -e '/^      context: \.$/d; /^      dockerfile: Dockerfile.legacy$/d' compose.https.yaml > "$out/compose.yaml"
test "$(grep -c '^    image: ' "$out/compose.yaml")" = 2
! grep -q 'build:' "$out/compose.yaml"
cp HTTPS.md UPGRADE.md HANDOFF.md OPERATIONS.md "$out/"
echo "$GITHUB_SHA" > "$out/REVISION"
(cd "$out" && sha256sum compose.yaml *.md REVISION > SHA256SUMS)
