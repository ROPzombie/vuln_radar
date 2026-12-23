# syntax=docker/dockerfile:1
# The UI, built into static files and served by nginx (service proxy). No Node
# runs in production; the build stage is thrown away.
#
# Base images are pinned by tag AND digest. When upgrading, update both together:
#   docker buildx imagetools inspect node:<tag>
# nginx is the official image (stable branch), run without root by this file. Until 2026-11-26
# it was nginxinc/nginx-unprivileged, which had no release for nginx's security fixes of
# 2026-11-18 (1.30.7) a week later; the official image has them the same day.
ARG NODE_IMAGE=node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4
ARG NGINX_IMAGE=nginx:1.30.9-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682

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
# Alpine's security updates since the nginx image was built (scripts/scan-images.sh
# finds what is missing). nginx itself comes from nginx.org with the image and moves
# with NGINX_IMAGE only.
# The day of the distribution's updates. Docker keeps the layer below in its build cache for
# as long as the base image and this day are the same, on the development machine and on the
# host alike: move the day forward when scripts/scan-images.sh finds a fix the image lacks and
# the base image has no newer build.
ARG OS_UPDATES=2026-12-23
RUN : "updates of ${OS_UPDATES}" && apk upgrade --no-cache
# Without root: the main configuration has no "user" line and keeps the pid file and
# temporary files under /tmp. Everything stays owned by root, so the nginx user (101)
# can read its configuration and the UI and change neither; what it writes at start
# (conf.d from the templates, /tmp) are tmpfs mounts in docker-compose.yml.
COPY --chmod=644 nginx.conf /etc/nginx/nginx.conf
COPY --from=build /src/dist /usr/share/nginx/html
STOPSIGNAL SIGQUIT
USER 101
# Configuration templates are mounted by docker-compose.yml (nginx/templates).
EXPOSE 8443
