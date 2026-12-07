# Multi-stage non-root commercial-safe images for AI OSINT Hub (Apache-2.0 + optional EE)
ARG PYTHON_VERSION=3.12-slim

# ── Stage 0: Pure Apache-2.0 Core Wheel (ZERO ee/ files) ───────────────
FROM python:${PYTHON_VERSION} AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
RUN python -m pip install --no-cache-dir --upgrade pip build

COPY pyproject.toml requirements.txt README.md LICENSE NOTICE ./
COPY hub ./hub

RUN python -m build --wheel --outdir /wheels


# ── Stage 1: `core` — Pure Apache-2.0 Core (100% permissive deps) ──────
FROM python:${PYTHON_VERSION} AS core

LABEL org.opencontainers.image.title="ai-osint-hub-core" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/hamidaliyev091/ai_osint_hub"

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AI_OSINT_HUB_HOME=/data

RUN groupadd --gid 10001 osint \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/osint --shell /usr/sbin/nologin osint \
    && mkdir -p /data /home/osint/.ai_osint_hub \
    && chown -R 10001:10001 /data /home/osint

COPY --from=builder /wheels /tmp/wheels
RUN python -m pip install --no-cache-dir /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

VOLUME ["/data"]
WORKDIR /data
USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).read()"]

# Refuses non-loopback startup unless AI_OSINT_HUB_API_TOKEN is set (or explicit --unsafe-no-auth).
CMD ["ai-osint-hub", "serve", "--host", "0.0.0.0", "--port", "8000"]


# ── Stage 2: `recon` — Core + Permissive-Only External Recon Binaries ───
# Excludes all copyleft/NPSL tools (nmap, whatweb, hydra, theHarvester, holehe, ghunt).
# Operators needing those locally bring BYO host binaries or opt into Dockerfile.community-oss.
FROM core AS recon

LABEL org.opencontainers.image.title="ai-osint-hub-recon" \
      org.opencontainers.image.licenses="Apache-2.0"

USER root

ARG SUBFINDER_VER=2.17.0
ARG SUBFINDER_SHA256=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG NUCLEI_VER=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG FFUF_VER=2.3.0
ARG FFUF_SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG AMASS_VER=v5.1.3
ARG AMASS_SHA256=4c12b725e4ce4981ece93a5e1566bd7391be1f349468856a79d31a43012ae201
ARG GITLEAKS_VER=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tesseract-ocr \
        unzip \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(dpkg --print-architecture)" = "amd64" \
    && curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VER}/subfinder_${SUBFINDER_VER}_linux_amd64.zip" -o /tmp/subfinder.zip \
    && echo "${SUBFINDER_SHA256}  /tmp/subfinder.zip" | sha256sum -c - \
    && unzip -j /tmp/subfinder.zip subfinder -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/subfinder \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip" -o /tmp/nuclei.zip \
    && echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c - \
    && unzip -j /tmp/nuclei.zip nuclei -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/nuclei \
    && curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_amd64.tar.gz" -o /tmp/ffuf.tgz \
    && echo "${FFUF_SHA256}  /tmp/ffuf.tgz" | sha256sum -c - \
    && mkdir -p /tmp/ffuf_ext && tar -xzf /tmp/ffuf.tgz -C /tmp/ffuf_ext \
    && find /tmp/ffuf_ext -type f -name ffuf -exec install -m 0755 {} /usr/local/bin/ffuf \; \
    && curl -fsSL "https://github.com/owasp-amass/amass/releases/download/${AMASS_VER}/amass_linux_amd64.tar.gz" -o /tmp/amass.tgz \
    && echo "${AMASS_SHA256}  /tmp/amass.tgz" | sha256sum -c - \
    && mkdir -p /tmp/amass_ext && tar -xzf /tmp/amass.tgz -C /tmp/amass_ext \
    && find /tmp/amass_ext -type f -name amass -exec install -m 0755 {} /usr/local/bin/amass \; \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/gitleaks_${GITLEAKS_VER}_linux_x64.tar.gz" -o /tmp/gitleaks.tgz \
    && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
    && mkdir -p /tmp/gitleaks_ext && tar -xzf /tmp/gitleaks.tgz -C /tmp/gitleaks_ext \
    && find /tmp/gitleaks_ext -type f -name gitleaks -exec install -m 0755 {} /usr/local/bin/gitleaks \; \
    && rm -rf /tmp/subfinder.zip /tmp/nuclei.zip /tmp/ffuf.tgz /tmp/ffuf_ext /tmp/amass.tgz /tmp/amass_ext /tmp/gitleaks.tgz /tmp/gitleaks_ext \
    && python -m pip install --no-cache-dir maigret h8mail

USER 10001:10001


# ── Stage 3: `ee` — Enterprise Edition Deliverables Over Clean Recon ─────
FROM recon AS ee

LABEL org.opencontainers.image.title="ai-osint-hub-ee" \
      org.opencontainers.image.licenses="Apache-2.0 AND Commercial-EE"

USER root

RUN python -m pip install --no-cache-dir "reportlab>=4.2" "python-docx>=1.1"
COPY ee /opt/ai-osint-hub-ee/ee
RUN chown -R 10001:10001 /opt/ai-osint-hub-ee

ENV PYTHONPATH=/opt/ai-osint-hub-ee

USER 10001:10001
