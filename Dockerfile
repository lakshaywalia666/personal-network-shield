FROM node:24-bookworm-slim
WORKDIR /opt/shield
COPY *.mjs package.json ./
COPY dashboard/ dashboard/
RUN install -d -m 0700 -o node -g node /var/lib/shield
USER node
ENV SHIELD_STATE_DIR=/var/lib/shield
CMD ["node", "server.mjs"]
