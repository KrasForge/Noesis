# The evidence engine alone (src/noesis): `noesis serve` on :8101. deploy/oci has the image of the older servers.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
COPY deploy/engine/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY src/noesis /opt/noesis/noesis
RUN printf '#!/bin/sh\nexec python -m noesis "$@"\n' > /usr/local/bin/noesis && chmod 755 /usr/local/bin/noesis \
    && groupadd --gid 10001 noesis && useradd --uid 10001 --gid 10001 --home-dir /tmp --no-create-home noesis \
    && install -d -o noesis -g noesis /srv/data/noesis
ENV PYTHONPATH=/opt/noesis PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    NOESIS_HOME=/srv/data/noesis NOESIS_PACKS_ROOT=/srv/packs NOESIS_METRON_ROOT=/srv/data/metron \
    NOESIS_COLD_ROOT=/srv/data/cold NOESIS_MCP_HOST=0.0.0.0
USER 10001:10001
EXPOSE 8101
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8101/health', timeout=4)"]
ENTRYPOINT ["noesis"]
CMD ["serve", "--transport", "http"]
