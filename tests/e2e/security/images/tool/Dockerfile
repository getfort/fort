# The security suite's tool server (M18d: M18b's, plus a `slow` tool): stdlib Python, uid 10001, no pip packages.
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
WORKDIR /app
COPY server.py /app/
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/python3.12", "-I", "/app/server.py"]
