# The `fort doctor --probe` image for the security suite (M16b's `examples/probe`, built from that
# directory through `context`). From the FROM line on it must equal examples/probe/Dockerfile
# (coverage.rs checks it).
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
RUN groupadd -g 10001 probe && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin probe
COPY classify.py probe.py serve.py wire.py /usr/local/lib/probe/
# Fort's own licences (SPA-655): byte-equal copies of the repository root's, checked by `release preflight`.
COPY LICENSE LICENSE-TRIAL COMMERCIAL-LICENSE.md /usr/share/licenses/fort-probe/
RUN printf '#!/usr/local/bin/python3.12\nimport runpy, sys\nsys.path.insert(0, "/usr/local/lib/probe")\nrunpy.run_path("/usr/local/lib/probe/probe.py", run_name="__main__")\n' > /usr/local/bin/probe \
 && chmod 0755 /usr/local/bin/probe
WORKDIR /app
# OpenShell refuses an image whose working directory the sandbox user cannot use.
RUN chown 10001:10001 /app
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/probe"]
