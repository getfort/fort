# fake-llm (CI only, design/14 §3.5): scripted Anthropic Messages API, standard library only.
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
WORKDIR /app
COPY fake_llm.py script.json ./
USER 65534:65534
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/python3.12", "/app/fake_llm.py"]
