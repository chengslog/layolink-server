FROM scratch
ARG REVISION
LABEL org.opencontainers.image.source="https://github.com/chengslog/layolink-server" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.title="Read-only one-shot metadata classification"
COPY roots/ /
COPY --chmod=0555 check /check
COPY licenses/ /licenses/
ENV GOTRACEBACK=none
USER 1000:1000
ENTRYPOINT ["/check"]
