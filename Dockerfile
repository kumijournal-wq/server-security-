FROM n8nio/n8n:2.50.18@sha256:8b7d7c8410d6473c196a18ee51e76e90262b1f5f44362d08ef3980552d75d969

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
COPY workflows/site-check.json workflows/security-maintenance.json workflows/vulnerability-sync.json ./workflows/
COPY vulnerability/*.mjs ./vulnerability/
COPY vulnerability/migrations/*.sql ./vulnerability/migrations/
COPY hardening/*.js ./hardening/
COPY security/*.mjs security/asvs-baseline.json ./security/

USER node
ENV PORT=8080 \
    SITE_CHECK_N8N_BIN=/usr/local/bin/n8n
# Keep the first FROM line as the single version pin for Dependabot and this check.
RUN --mount=type=bind,source=Dockerfile,target=/tmp/site-signal.Dockerfile \
    test "$(id -u)" != 0 && test -w .runtime && test ! -w ./scripts && \
    read -r instruction image < /tmp/site-signal.Dockerfile && test "$instruction" = FROM && \
    version=${image#n8nio/n8n:} && test "$N8N_RELEASE_TYPE" = stable && \
    test "$(n8n --version)" = "${version%@*}" && node scripts/verify-container-parsers.mjs && \
    node --input-type=module -e "await import('./vulnerability/hosted.mjs')"

EXPOSE 8080
ENTRYPOINT ["tini", "--"]
CMD ["/usr/bin/node", "scripts/start.mjs", "--public"]
