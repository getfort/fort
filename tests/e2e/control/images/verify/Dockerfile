# The clean container for `fort ledger verify` offline (LED-003): a pinned Ubuntu 24.04 and
# nothing else, the glibc the `fort` binary built on the Ubuntu 24.04 VM links against (2.39; a
# Debian bookworm base has 2.36 and cannot run it). The step mounts only the `fort` binary, the
# export and the public key, with no network.
FROM ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289
USER 65534:65534
