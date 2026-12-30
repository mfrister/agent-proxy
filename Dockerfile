# syntax=docker/dockerfile:1
FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /app

# Dependencies first, so source edits don't invalidate this layer.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=.python-version,target=.python-version \
    uv sync --frozen --no-dev --no-install-project

COPY *.py config.default.yaml ./

# Unprivileged user. /config holds config.yaml (and optionally the secrets
# file); it must be writable, since permanent allows and service edits are
# written back to it. ~/.mitmproxy holds the generated CA: keep it on a
# volume so clients don't need a new cert after every container restart.
RUN useradd --create-home --uid 1000 agent-proxy \
    && mkdir -p /config /run/user/1000 /home/agent-proxy/.mitmproxy \
    && cp config.default.yaml /config/config.yaml \
    && chown -R agent-proxy:agent-proxy /config /run/user/1000 /home/agent-proxy/.mitmproxy \
    && chmod 0700 /run/user/1000

USER agent-proxy

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PROXY_CONFIG=/config/config.yaml \
    XDG_RUNTIME_DIR=/run/user/1000

VOLUME ["/config", "/home/agent-proxy/.mitmproxy"]
EXPOSE 8080

# Inside the container the proxy has to listen on all interfaces; restrict
# who can reach it where the port is published (e.g. -p 127.0.0.1:8080:8080).
# The management API stays on its Unix socket: use the TUI via docker exec.
CMD ["mitmdump", "--listen-host", "0.0.0.0", "-s", "/app/addon.py"]
