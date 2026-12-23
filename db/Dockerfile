# syntax=docker/dockerfile:1
# The database: the official PostgreSQL image with Alpine's security updates since it was
# built. The official image is rebuilt when PostgreSQL has a release or its own base image
# moves, and twice in a row it lacked fixes Alpine had (libxml2 in November 2026, BusyBox in
# December). PostgreSQL itself is compiled into the image and moves with POSTGRES_IMAGE only.
#
# Pinned by tag AND digest. When upgrading, update both together:
#   docker buildx imagetools inspect postgres:<tag>
ARG POSTGRES_IMAGE=postgres:18.7-alpine3.24@sha256:35e905948140421ac0f2eb620a4c387d3d9de12d20e6654f14917dbd2851e0df

FROM ${POSTGRES_IMAGE}
# The day of the distribution's updates. Docker keeps the layer below in its build cache for
# as long as the base image and this day are the same, on the development machine and on the
# host alike: move the day forward when scripts/scan-images.sh finds a fix the image lacks and
# the base image has no newer build.
ARG OS_UPDATES=2026-12-23
RUN : "updates of ${OS_UPDATES}" && apk upgrade --no-cache
# The image's postgres user. docker-compose.yml names it too: started as it, the entrypoint
# needs no root and no capabilities.
USER 70:70
