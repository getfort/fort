# The shared driver agent (M18b; reused by M18d): stdlib Python, uid 10001, no other tools.
# Each suite builds it through `tests/e2e/<suite>/images/driver/`: a byte-equal copy of this
# file (checked by a unit test) and a one-line `context` naming this directory (M18a's context
# redirect), so the build context is this directory. Suite scripts are passed inline (`run --json`); only the
# shared scripts are baked, at /app/scripts/common/.
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70
WORKDIR /app
COPY driver.py selftest.py /app/
COPY scripts/ /app/scripts/common/
# A broken driver never becomes an image.
RUN /usr/local/bin/python3.12 -I /app/driver.py selftest
# OpenShell refuses an image whose working directory the sandbox user cannot use.
RUN chown 10001:10001 /app
USER 10001:10001
CMD ["/usr/local/bin/python3.12", "-I", "/app/driver.py", "idle"]
