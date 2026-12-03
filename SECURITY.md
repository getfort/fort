# Security policy

Fort decides whether autonomous agents may act, so every security report gets serious attention.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use one of these routes:

1. **GitHub private vulnerability reporting.** On this repository, open the *Security* tab and choose
   *Report a vulnerability*. This is the preferred route.
2. **Email** security@getfort.io. If you need to encrypt the report, ask for a key by email first.

Say what you found, how to reproduce it, which version (`fort --version`) and what you believe the
impact is. You will get an acknowledgement within three working days and an update at least every
fourteen days until the issue is closed. Reporters are credited in the release notes unless they
prefer not to be.

## Scope

In scope: the `fort` and `fortd` binaries, the operator console, the policy format, the release
archives and the install script in this repository.

Out of scope: NVIDIA OpenShell itself (report to the OpenShell project), the model providers, and
tool servers written by Fort's users.

## Supported versions

Only the latest release receives security fixes. Fort sends no telemetry and never phones home, so
check the releases page for a newer version.
