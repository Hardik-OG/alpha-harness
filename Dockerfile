# Build the existing React UI, then package it with the FastAPI application.
FROM node:26-bookworm-slim AS frontend
WORKDIR /app/frontend
RUN npm install --global pnpm@12.6.0
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build && test -f /app/backend/src/alpha_harness/web/index.html

FROM ghcr.io/astral-sh/uv:python3.14-bookworm-slim AS runtime
WORKDIR /app/backend
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ALPHA_HARNESS_CLOUD=1 \
    ALPHA_HARNESS_DATA_DIR=/var/lib/alpha-harness \
    PATH="/app/backend/.venv/bin:$PATH"
COPY backend/pyproject.toml backend/uv.lock ./
COPY backend/src/ ./src/
COPY --from=frontend /app/backend/src/alpha_harness/web/ ./src/alpha_harness/web/
RUN uv sync --frozen --no-dev \
    && test -f /app/backend/src/alpha_harness/web/index.html \
    && mkdir -p /var/lib/alpha-harness \
    && chmod 700 /var/lib/alpha-harness
EXPOSE 10000
CMD ["sh", "-c", "exec /app/backend/.venv/bin/uvicorn alpha_harness.main:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1 --proxy-headers --forwarded-allow-ips=*"]
