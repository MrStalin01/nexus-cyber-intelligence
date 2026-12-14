# syntax=docker/dockerfile:1
# Imagen de NEXUS: compila la SPA y la sirve desde el backend FastAPI. Incluye Nmap.

FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap libcap2-bin libimage-exiftool-perl ca-certificates \
 && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f /usr/bin/nmap)" \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 1000 nexus
WORKDIR /app
COPY backend/ /app/backend/
RUN pip install /app/backend
COPY --from=web /web/dist /app/frontend/dist
RUN mkdir -p /app/data /app/tools && chown -R nexus:nexus /app/data /app/tools
USER nexus
ENV NEXUS_DATA_DIR=/app/data NEXUS_TOOLS_DIR=/app/tools
EXPOSE 8700
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://{os.environ.get(\"NEXUS_HOST\",\"127.0.0.1\")}:{os.environ.get(\"NEXUS_PORT\",\"8700\")}/api/health')"
CMD ["nexus", "serve"]
