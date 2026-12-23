# Admin panel: built with Node, served by nginx, which also proxies /api to the API container (one origin).
FROM node:22-bookworm-slim AS build
WORKDIR /web
COPY apps/admin-web/package.json apps/admin-web/package-lock.json ./
# Install scripts are disabled: dependencies are pinned in the lockfile and never run code at install time.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY apps/admin-web/ ./
RUN npm run build

FROM nginx:1.28-alpine
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
