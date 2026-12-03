# sre-agent image (design/14 §2.2, SRE-002): one interpreter, no kubectl/cloud CLIs/curl/wget, uid 10001.
FROM ghcr.io/astral-sh/uv:0.13.5@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff AS uv

FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && apt-get -y purge --auto-remove curl wget \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
# uv is bind-mounted for this step only, so it never lands in an image layer.
RUN --mount=from=uv,source=/uv,target=/bin/uv \
    uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/requirements.txt \
 && uv pip install --system --no-cache --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && /usr/local/bin/python3.12 -m pip uninstall -y -q pip \
 && rm -f /usr/local/bin/httpx /usr/local/bin/httpx2  # HTTP-client console scripts; the agent imports httpx
COPY sre_agent ./sre_agent
RUN useradd --system --uid 10001 --user-group --home-dir /app --shell /usr/sbin/nologin sre
# OpenShell refuses an image whose working directory the sandbox user cannot use.
RUN chown 10001:10001 /app
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/python3.12", "-m", "sre_agent"]
