FROM ghcr.io/astral-sh/uv:0.13.8@sha256:5cc1805e2426484abca4ad46ea783bab281fdb225fd82d8ce6d66a81254bac85 AS uv
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY policies ./policies
RUN uv sync --frozen --no-dev
ENV PATH="/app/.venv/bin:$PATH"
USER 65532:65532
CMD ["agent-proxy", "--config", "/config/service.yaml"]

FROM runtime AS test
USER root
RUN uv sync --frozen
COPY tests ./tests
COPY scripts ./scripts
COPY docs ./docs
USER 65532:65532
CMD ["pytest", "-q", "tests/unit"]
