# syntax=docker/dockerfile:1
# The UI, built into static files and served by nginx (service proxy). No Node
# runs in production; the build stage is thrown away.
#
# Base images are pinned by tag AND digest. When upgrading, update both together:
#   docker buildx imagetools inspect node:<tag>
# The nginx image is the same as in the r7ivm deployment.
ARG NODE_IMAGE=node:24.22.1-trixie-slim@sha256:43b9ba1142b8dcf33fa8f922ca1be85714adc444e0586c7cf7726daaeabc1bea
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.30.6-alpine-slim@sha256:5d8bb9437d74a600ec5dbf90c035451c724dc33eac8d3a71078f6f8612c345f6

FROM ${NODE_IMAGE} AS build
# pnpm in the version package.json names ("packageManager"), via corepack.
RUN corepack enable
WORKDIR /src
# Dependencies first, in their own layer: exactly the lock file, no install
# scripts (pnpm-workspace.yaml), nothing younger than 7 days.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm run build

FROM ${NGINX_IMAGE}
COPY --from=build /src/dist /usr/share/nginx/html
# Configuration templates are mounted by docker-compose.yml (nginx/templates).
EXPOSE 8443
