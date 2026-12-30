FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY LICENSE NOTICE.md /licenses/
RUN set -eu; cp "$(go env GOROOT)/LICENSE" /licenses/Go; \
    awk '$2 ~ /^v[0-9]/ {print $1 "@" $2}' go.mod > /modules; \
    while read -r mod; do \
      mkdir -p "/licenses/$mod"; \
      base="$(go env GOMODCACHE)/$mod"; \
      if [ -f "$base/LICENSE" ]; then file="$base/LICENSE"; else file="$base/LICENSE.md"; fi; \
      cp "$file" "/licenses/$mod/LICENSE"; \
    done < /modules
COPY *.go ./
COPY web ./web
COPY router/ax9000.sh ./router/ax9000.sh
ARG REVISION=development
ARG RELEASE_VERSION=development
RUN mkdir -p /rootfs/data /rootfs/private && chmod 700 /rootfs/data /rootfs/private && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.revision=${REVISION} -X main.releaseVersion=${RELEASE_VERSION}" -o /layolink .

FROM scratch
ARG REVISION=development
ARG RELEASE_VERSION=development
LABEL org.opencontainers.image.source="https://github.com/chengslog/layolink-server" \
      org.opencontainers.image.version="${RELEASE_VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=1000:1000 /rootfs/ /
COPY --from=build /licenses/ /licenses/
COPY --from=build /layolink /layolink
ENV GOMEMLIMIT=1024MiB GOMAXPROCS=2
USER 1000:1000
EXPOSE 8443 8445 18444
HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 CMD ["/layolink","probe"]
ENTRYPOINT ["/layolink"]
