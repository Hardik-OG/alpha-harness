# Build the existing React UI, then package it with the FastAPI application.
FROM node:26-bookworm-slim AS frontend
WORKDIR /app/frontend
RUN corepack enable && corepack prepare pnpm@12.6.0 --activate
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm build

FROM ghcr.io/astral-sh/uv:python3.14-bookworm-slim AS runtime
WORKDIR /app/backend
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ALPHA_HARNESS_CLOUD=1 \
    ALPHA_HARNESS_DATA_DIR=/var/lib/alpha-harness
COPY backend/pyproject.toml backend/uv.lock ./
COPY backend/src/ ./src/
COPY --from=frontend /app/backend/src/alpha_harness/web/ ./src/alpha_harness/web/
RUN uv sync --frozen --no-dev
EXPOSE 10000
CMD ["sh", "-c", "exec uv run --no-sync uvicorn alpha_harness.main:app --host 0.0.0.0 --port ${PORT:-10000} --proxy-headers --forwarded-allow-ips=*"]
