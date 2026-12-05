FROM n8nio/n8n:2.45.6@sha256:45edf89655fd66dd55ea9336c1791ad14777599fdbf6c5aec6db583ede99a40b

USER root
WORKDIR /opt/site-signal
RUN mkdir -p .runtime && chown node:node .runtime && chmod 700 .runtime
COPY collector/*.mjs ./collector/
COPY fixtures/sample.json ./fixtures/
COPY rules/*.js ./rules/
COPY scripts/engine.mjs scripts/startup-diagnosis.mjs ./scripts/
COPY public/ ./public/
COPY scripts/start.mjs scripts/cloudflare-gateway.mjs scripts/verify-container-parsers.mjs ./scripts/
COPY web/server.mjs ./web/
COPY workflows/site-check.json ./workflows/

USER node
ENV PORT=8080 \
    SITE_CHECK_N8N_BIN=/usr/local/bin/n8n
RUN test "$(id -u)" != 0 && test -w .runtime && test ! -w ./scripts && \
    test "$(n8n --version)" = "2.45.6" && node scripts/verify-container-parsers.mjs

EXPOSE 8080
ENTRYPOINT ["tini", "--"]
CMD ["/usr/bin/node", "scripts/start.mjs", "--public"]
