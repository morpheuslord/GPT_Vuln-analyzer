# syntax=docker/dockerfile:1.7
# GVA container image: web assets, then the wheel, then a slim runtime.
#
#   docker build -t gva .
#   docker run --rm gva --version
#   docker run --rm -p 8000:8000 -e GVA_API_TOKEN=... gva serve --host 0.0.0.0
#
# The container runs as the unprivileged "gva" user, which covers nmap profiles 1-4 (TCP connect).
# Root-only nmap profiles (SYN scans, OS detection, profiles 5-10) need raw sockets. Opt in per run,
# with only the capabilities nmap needs:
#   docker run --rm --user root --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN gva scan nmap ...
# They also need --allow-intrusive and a scope file that allows it.

ARG PYTHON_VERSION=3.12
ARG NODE_VERSION=22

# ---- Stage 1: build the web UI (skipped when the repo has no web/ folder) ----
FROM node:${NODE_VERSION}-slim AS web
WORKDIR /app
RUN --mount=type=bind,source=.,target=/ctx \
    mkdir -p /app/src/gva/interfaces/web/static \
    && if [ -f /ctx/web/package.json ]; then \
         cp -r /ctx/web /app/web \
         && cd /app/web && npm ci && npm run build; \
       fi

# ---- Stage 2: build the wheel ----
FROM python:${PYTHON_VERSION}-slim AS build
# There is no .git inside the build context, so the version is passed in.
ARG GVA_VERSION=3.0.0.dev0
ENV SETUPTOOLS_SCM_PRETEND_VERSION=${GVA_VERSION} \
    UV_LINK_MODE=copy
RUN pip install --no-cache-dir uv
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY --from=web /app/src/gva/interfaces/web/static ./src/gva/interfaces/web/static
RUN uv build --wheel --out-dir /dist

# ---- Stage 3: runtime ----
FROM python:${PYTHON_VERSION}-slim AS runtime
# testssl.sh is pinned to a release and its tarball checksum. The build refuses to go on when the
# checksum is empty or does not match. When you change TESTSSL_VERSION, change TESTSSL_SHA256 with it:
#   curl -fsSL https://github.com/testssl/testssl.sh/archive/refs/tags/v<version>.tar.gz | sha256sum
ARG TESTSSL_VERSION=3.2.0
ARG TESTSSL_SHA256=f3969c152c0fe99a2a90e8c8675ab677d77608ac77c957a95497387c36363c32
LABEL org.opencontainers.image.title="GVA" \
      org.opencontainers.image.description="Hybrid deterministic and LLM security triage" \
      org.opencontainers.image.source="https://github.com/morpheuslord/GPT_Vuln-analyzer" \
      org.opencontainers.image.licenses="MIT"

# nmap for the network tool; the rest are what testssl.sh shells out to.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap openssl ca-certificates curl procps dnsutils bsdextrautils \
    && rm -rf /var/lib/apt/lists/*

# testssl.sh (GPL-2.0) stays a separate process; GVA only calls it when it is present.
RUN if [ -z "${TESTSSL_SHA256}" ]; then \
        echo "TESTSSL_SHA256 is empty: refusing to install an unverified testssl.sh" >&2; exit 1; \
    fi \
    && curl -fsSL -o /tmp/testssl.tgz \
        "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" \
    && echo "${TESTSSL_SHA256}  /tmp/testssl.tgz" | sha256sum -c --strict - \
    && mkdir -p /opt/testssl \
    && tar -xzf /tmp/testssl.tgz -C /opt/testssl --strip-components=1 \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && rm /tmp/testssl.tgz

RUN pip install --no-cache-dir uv
COPY --from=build /dist /dist
RUN uv pip install --system --no-cache "$(ls /dist/*.whl)[all]" \
    && rm -rf /dist

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin gva \
    && mkdir -p /data /work \
    && chown gva:gva /data /work
COPY THIRD_PARTY_NOTICES* /usr/share/doc/gva/
USER gva
ENV GVA_DATA_DIR=/data \
    GVA_STATE_PATH=/data/state.db \
    PYTHONUNBUFFERED=1
WORKDIR /work
VOLUME ["/data"]
EXPOSE 8000
ENTRYPOINT ["gva"]
CMD ["--help"]
