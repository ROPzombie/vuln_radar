# syntax=docker/dockerfile:1
# One image for api, worker, worker-egress and the migrate job; docker-compose.yml
# picks the command.
#
# Base images are pinned by tag AND digest, so a moved or tampered upstream tag
# cannot change what gets deployed. When upgrading, update both together:
#   docker buildx imagetools inspect python:<tag>
ARG PYTHON_IMAGE=python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
# uv leaves its lock files world-writable (mode 0666). A vulnerability scan of
# the host reads every layer on its own, build stages included, so the bit is
# cleared in the RUN that creates the files: a later layer would not undo it.
ARG NO_WORLD_WRITABLE="find / -xdev -type f -perm -0002 -exec chmod o-w {} +"
WORKDIR /src
# Dependencies first, in their own layer. Installed from uv.lock only
# (--locked fails if it is out of date); uv checks every file's hash.
COPY pyproject.toml uv.lock ./
COPY vendor/*.whl ./vendor/
RUN uv sync --locked --no-dev --no-install-project \
 && ${NO_WORLD_WRITABLE}
COPY src ./src
RUN uv sync --locked --no-dev --no-editable \
 && ${NO_WORLD_WRITABLE}

FROM ${PYTHON_IMAGE}
# Must match the tmpfs uid/gid in docker-compose.yml.
ARG APP_UID=10010
ARG APP_GID=10010
# An unprivileged user; the code stays root-owned, so a compromised process
# cannot modify it. setuid/setgid bits are stripped as defence in depth
# (compose also sets no-new-privileges).
# /var/lib/radar/rapid7 is where the Rapid7 export files wait between the two
# workers; created here so that its Docker volume belongs to the app user.
# Debian's security updates since the base image was built (scripts/scan-images.sh
# finds what is missing), and no pip: the application never installs anything,
# and pip's vendored libraries are old copies that scanners flag.
# The day of the distribution's updates. Docker keeps the layer below in its build cache for
# as long as the base image and this day are the same, on the development machine and on the
# host alike: move the day forward when scripts/scan-images.sh finds a fix the image lacks and
# the base image has no newer build.
ARG OS_UPDATES=2026-12-23
RUN : "updates of ${OS_UPDATES}" \
 && apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/python3.*/site-packages/pip* /usr/local/bin/pip* \
 && groupadd --system --gid "${APP_GID}" radar \
 && useradd --system --uid "${APP_UID}" --gid radar --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin radar \
 && install -d -o "${APP_UID}" -g "${APP_GID}" -m 0700 /var/lib/radar/rapid7 /var/lib/radar/feeds \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER ${APP_UID}:${APP_GID}
EXPOSE 8000
ENTRYPOINT ["bgk-vuln-radar"]
CMD ["api"]
