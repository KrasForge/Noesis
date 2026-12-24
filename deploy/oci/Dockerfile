FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY deploy/oci/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
# The second line is what the MCP servers and the NATS outbox need.
RUN pip install --no-cache-dir httpx==0.28.1 'bcrypt>=5,<6' \
    'fastmcp>=3,<4' 'mcp>=1.28.1,<2' 'nats-py>=2.9,<3'

RUN groupadd --gid 10001 noesis \
    && useradd --uid 10001 --gid 10001 --home-dir /app --no-create-home noesis \
    && mkdir -p /data/logs /data/packs /models-cache \
    && chown -R noesis:noesis /app /data /models-cache

COPY --chown=noesis:noesis src/ ./src/
COPY --chown=noesis:noesis services/ ./services/
COPY --chown=noesis:noesis apps/ ./apps/
COPY --chown=noesis:noesis tools/ ./tools/
COPY --chown=noesis:noesis config/ ./config/
COPY --chown=noesis:noesis configs/ ./configs/
COPY --chown=noesis:noesis contracts/ ./contracts/
COPY --chown=noesis:noesis models/ ./models/
COPY --chown=noesis:noesis packs/ ./packs/
COPY --chown=noesis:noesis db/ ./db/

# The subject areas, pinned to a commit. They are available but off until NOESIS_AREAS names them.
ADD --chown=noesis:noesis https://github.com/KrasForge/noesis-packs.git#93a22ff85056b4f5db9fa0de8f5ee508514cc30b /opt/noesis-packs
ENV NOESIS_PACKS_DIR=/opt/noesis-packs

USER noesis
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=5 \
  CMD curl -fsS http://localhost:8000/health || exit 1

CMD ["uvicorn", "src.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--timeout-keep-alive", "30"]
