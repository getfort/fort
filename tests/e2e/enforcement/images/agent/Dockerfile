# The enforcement suite's agent image (M18b): Python, curl (a binary the policy does not list,
# PRV-002), Node from Debian and Claude Code 2.1.310 from npm (the version M0 ran, L-E1),
# whose native binary resolves to /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/
# claude.exe. Built before the egress guard goes up. Bookworm is merged-/usr, so the x86_64
# loader resolves under /usr (RTM-012's read-only set has no /lib64).
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl nodejs npm \
 && npm install -g @anthropic-ai/claude-code@2.1.310 \
 && npm cache clean --force \
 && rm -rf /var/lib/apt/lists/* \
 && test -x /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe \
 && test -L /lib64 -o ! -e /lib64
WORKDIR /app
COPY probe.py cc_loop.py mcp.json /app/
# OpenShell refuses an image whose working directory the sandbox user cannot use.
RUN chown 10001:10001 /app
USER 10001:10001
CMD ["/usr/local/bin/python3.12", "-I", "/app/probe.py", "idle"]
