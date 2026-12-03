# Releasing Fort

How a Fort version is built, checked, signed and published (build-plan M20a). `release.yml` does
the work; the owner pushes the tags, holds the signing key and signs. Nothing is published unless
every gate is green on the tagged commit.

## One-time: the signing key

Done on 2026-11-10 (key id `8C23CCEAFCFD30E2`).

1. On the owner's Mac: `minisign -G -p ~/.config/fort-release/minisign.pub -s
   ~/.config/fort-release/minisign.key` with a passphrase only the owner knows. The secret key
   never leaves the Mac; CI never holds it. `release sign` reads it from there unless `--key`
   names another file.
2. Put the public key (the `RW…` line of `minisign.pub`) in `crates/fort-config/src/manifest.rs`
   `EMBEDDED`, as `[signing] minisign_pubkey`, in a release-prep PR. Without it,
   `cargo xtask release` refuses to build, assemble or verify a release.

## One-time: who may push release tags (the owner's setting)

Agents act through the owner's GitHub account, so an approval from that account proves nothing on
its own. The release checks refuse a tag whose commit is not on `main`, or that carries a signing
key other than `main`'s. To also stop anyone else from pushing a release tag, the owner adds a
**tag ruleset** in the repository settings that limits creating, updating and deleting `v*` and
`probe-*` tags to themselves. Only the owner changes repository rulesets.

## Each release

1. **The probe image.** Push `probe-<version>`. `probe-build` and `probe-index` push
   `ghcr.io/getfort/fort-probe` for `linux/amd64` and `linux/arm64` and print its index digest
   in the job summary.
2. **The release-prep PR** sets the workspace version, pins
   `[fort.images] probe = "<the summary's reference>"` in `EMBEDDED`, and lists any recorded
   `blocked: [live]` decisions in `release/allowed-blocked.toml`. It merges like any PR.
3. **The tag.** Push `v<version>` on that commit, which must be on `main`. `release.yml` runs the
   gates below (`preflight` first refuses a tag off `main` or with a key other than `main`'s), then
   `assemble` makes a **draft** release: both archives, `release.toml`, both SBOMs, `install.sh`,
   `RELEASE-NOTES.md` and `SHA256SUMS`.
4. **Sign.** On the Mac, in a clean checkout of the tag, after `git fetch origin main`:
   `cargo xtask release sign v<version>`. It checks the checkout is clean and at the tag, that the
   tag's commit is on `origin/main` with `main`'s key, and that the draft's `SHA256SUMS` is byte
   for byte what that commit's successful `release.yml` push run assembled, with the `fort` and
   `fortd` that run's e2e gates tested (it reads the run with the owner's `gh`). Then it runs
   `verify --unsigned`, signs `SHA256SUMS` with `minisign -S -l` (it asks for the passphrase),
   verifies the signed release against the checkout's key, and uploads `SHA256SUMS.minisig`.
   If it stops (a mistyped passphrase, a network error), run it again as is: it downloads
   everything afresh and replaces any signature an earlier attempt uploaded.
5. **Publish.** Run the `release` workflow by hand with `publish: v<version>`. It checks out the
   tag and runs `cargo xtask release publish`: the same checks as `sign`, then `verify` with that
   checkout's key (never a key from the download), and only then makes the release public. rc
   tags are refused.

## The gates (`assemble` needs every one)

| Gate | What a failure means |
|---|---|
| `preflight` | The tag isn't `v<x.y.z>[-rc[.N]]` matching `fort_version`, its commit isn't on `main`, or its signing key isn't `main`'s; the manifest lacks the probe, the key or a profile hash; `testkit-endpoints` is in the build; the escape marker rules break; or the probe image wasn't built from this tag's `examples/probe/` (a hard gate). |
| `contracts` | A contract in CONTRACTS.md has no test citing it (`cargo xtask contracts`). |
| `buf` | `proto/fort/v1` breaks `buf lint` or `buf breaking` against the previous release (API-003). |
| `bench`, `bench-musl` | The gate's p99 is 20 ms or more, with glibc or with musl (ENF-009), or the runner has fewer than 4 CPUs (a setup error, never a verdict). |
| `build` | A binary isn't static for its architecture, lacks the manifest, carries the escape marker, or a caller set `RUSTFLAGS`, `RUSTC` or a wrapper (in the environment or any Cargo config). |
| `e2e` | A suite failed on the shipped binaries, ran another `fortd`, used a rewritten manifest, or reported a `blocked` step without a recorded decision. |
| `live` | A pinned gateway tarball's SHA-256, or a pinned image's digest, doesn't match what is published. |

**The bench runner.** Both benches run on a runner with ≥ 4 CPUs (`fort-ci`, 6 CPUs): the gate and
its simulated load share the machine, and GitHub's 2-CPU `ubuntu-24.04` cannot hold both (SPA-672).
The enforcing bench needs fort-ci (or a ≥ 4-CPU runner); if the CI cluster was turned off, re-apply
it (`deploy/ci-arc/RUNBOOK.md`) before tagging. A GitHub larger runner instead is an owner question
(SPA-677).

`blocked: L-I9` on `prv_008_sandbox_env_scan` is accepted, and holds Google Vertex back: the release
notes say it isn't supported in that release, and `assemble` refuses a support matrix that lists it.

## Dry runs

A `v<version>-rc[.N]` tag runs every gate, makes a pre-release draft and runs `dry-run-install`
(`install.sh` signed with a throwaway key, a tampered copy that must fail, `sudo fort up
--dry-run`). Sign it once to check signing, then delete the draft and the tag; it is never
published. Users install with `install.sh` (it needs `minisign`; `--probe-login` pre-pulls the
private probe image by its pinned digest).

## A lost or compromised signing key

v0 has no `fort upgrade`. Put a new key in `EMBEDDED` in a release-prep PR and ship a new release;
users reinstall with its `install.sh`. A release is only trusted through the key in its own tag.

## Fort's own licences

Fort's own licences ship in each release archive and in the probe image (SPA-655): `LICENSE`,
`LICENSE-TRIAL` (the free-trial licence `COMMERCIAL-LICENSE.md` and the root `Cargo.toml`
`license` both name) and `COMMERCIAL-LICENSE.md`. `release build` and `preflight` refuse a
checkout whose files are missing, empty or not those licences, and whose copies in
`examples/probe/` (the image's build context) differ from the root's; `assemble` and `verify`
refuse an archive whose copy differs from the checkout's. Change the root files and the copies
together. The probe image changes with them, so the release after this one needs a new
`probe-<version>` tag and a repinned `fort.images.probe`. The public Terraform module download
(SPA-527) is not built by this repository's release steps: check it at its next publish.

## To do

- Replace M18c's older-schema fixture with a real N−1 tag once one exists.
- Choose the public release channel before the first customer release (owner question 2); only
  `assemble`'s upload target and `install.sh`'s default URL change.
