# Intentionally vulnerable build input.
#
# This image exists so the pipeline's vulnerability gate has something to block.
# It is never pushed and never deployed: the point of the demo is that the gate
# stops it before admission control ever enters the picture.
#
# node:22-alpine is current and its OS packages are not the finding; the critical
# CVE comes from the pinned lodash version in package-lock.json.
FROM node:22-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY server.js ./

USER node
EXPOSE 8080

CMD ["node", "server.js"]
