FROM node:24-bookworm-slim
WORKDIR /app
RUN mkdir /data /tls && chown node:node /data /tls && chmod 700 /data /tls
COPY tls.mjs server.mjs exchange.mjs handoff.mjs ./
LABEL org.opencontainers.image.source="https://github.com/chengslog/layolink-server"
ENV DATA_DIR=/data HOST=0.0.0.0 PORT=8787 NODE_ENV=production
USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["node","-e","fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node","server.mjs","serve"]
