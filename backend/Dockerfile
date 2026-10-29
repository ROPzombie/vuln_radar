# syntax=docker/dockerfile:1
# One image for api, worker, worker-egress and the migrate job; docker-compose.yml
# picks the command.
#
# Base images are pinned by tag AND digest, so a moved or tampered upstream tag
# cannot change what gets deployed. When upgrading, update both together:
#   docker buildx imagetools inspect python:<tag>
ARG PYTHON_IMAGE=python:3.14.9-slim-trixie@sha256:b347e2dcbc7f0b6f9fb7182e9da6a187fb10ae715e0692518c1aed0eec94a700
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.5@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
# Dependencies first, in their own layer. Installed from uv.lock only
# (--locked fails if it is out of date); uv checks every file's hash.
COPY pyproject.toml uv.lock ./
COPY vendor/*.whl ./vendor/
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM ${PYTHON_IMAGE}
# Must match the tmpfs uid/gid in docker-compose.yml.
ARG APP_UID=10010
ARG APP_GID=10010
# An unprivileged user; the code stays root-owned, so a compromised process
# cannot modify it. setuid/setgid bits are stripped as defence in depth
# (compose also sets no-new-privileges).
# /var/lib/radar/rapid7 is where the Rapid7 export files wait between the two
# workers; created here so that its Docker volume belongs to the app user.
RUN groupadd --system --gid "${APP_GID}" radar \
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
