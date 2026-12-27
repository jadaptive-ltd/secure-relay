FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY src src
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim
WORKDIR /app
COPY --from=build /app /app
COPY LICENSE README.md ./
COPY LICENSES/ LICENSES/
COPY docs/ docs/
RUN mkdir /data && chown node:node /data
USER node
ENV RELAY_HOST=0.0.0.0
EXPOSE 8443
CMD ["node","src/server.js"]
