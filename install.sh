#!/bin/sh
# Fort installer (SPEC §4.1; RELEASING.md). Rendered by `cargo xtask release assemble`: the version,
# the release signing key and the download URL are filled in at release time.
#
#   curl -fsSL <release>/install.sh | sh
#   sh install.sh [--from <URL or folder>] [--dir <folder>] [--probe-login]
#
# It needs no root and changes nothing outside --dir and a temporary folder. It refuses unless
# minisign verifies SHA256SUMS against the key below, and the archive for this machine matches
# its SHA256SUMS line. Then it prints the `sudo … fort up` line to run next.
set -eu

FORT_VERSION="__FORT_VERSION__"
FORT_PUBKEY="__FORT_PUBKEY__"
FROM="__FORT_BASE_URL__"
DIR="./fort-${FORT_VERSION}"
PROBE_LOGIN=0

fail() {
    echo "fort install: $*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --from) [ $# -ge 2 ] || fail "--from needs a URL or a folder"; FROM="$2"; shift 2 ;;
        --dir) [ $# -ge 2 ] || fail "--dir needs a folder"; DIR="$2"; shift 2 ;;
        --probe-login) PROBE_LOGIN=1; shift ;;
        -h | --help) sed -n '2,10p' "$0"; exit 0 ;;
        *) fail "unknown option $1" ;;
    esac
done

[ "$(uname -s)" = "Linux" ] || fail "Fort runs on Linux only"
case "$(uname -m)" in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    *) fail "unsupported machine $(uname -m): Fort ships for x86_64 and aarch64" ;;
esac
for tool in sha256sum tar; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
command -v minisign >/dev/null 2>&1 || fail "minisign is required to check the release signature; install it with \`sudo apt install minisign\`"

NAME="fort-${FORT_VERSION}-${ARCH}-linux"
ARCHIVE="${NAME}.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

fetch() {
    case "$FROM" in
        https://*)
            command -v curl >/dev/null 2>&1 || fail "curl is required to download from a URL"
            # The URL is never echoed: it may carry a query string.
            curl -fsSL --proto '=https' -o "$TMP/$1" "${FROM%/}/$1" || fail "could not download $1"
            ;;
        *://*) fail "--from must be an https:// URL or a folder" ;;
        *) [ -f "$FROM/$1" ] || fail "$1 is not in $FROM"; cp "$FROM/$1" "$TMP/$1" ;;
    esac
}

for file in SHA256SUMS SHA256SUMS.minisig "$ARCHIVE"; do
    fetch "$file"
done

minisign -V -q -P "$FORT_PUBKEY" -m "$TMP/SHA256SUMS" -x "$TMP/SHA256SUMS.minisig" \
    || fail "the SHA256SUMS signature does not verify against Fort's release key"
grep -E "^[0-9a-f]{64}  ${ARCHIVE}\$" "$TMP/SHA256SUMS" > "$TMP/archive.sum" \
    || fail "SHA256SUMS has no line for $ARCHIVE"
(cd "$TMP" && sha256sum -c --strict --quiet archive.sum) || fail "$ARCHIVE does not match SHA256SUMS"

if [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    fail "$DIR is not empty"
fi
mkdir -p "$DIR"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP" --no-same-owner
for file in fort fortd release.toml LICENSE LICENSE-TRIAL COMMERCIAL-LICENSE.md THIRD-PARTY-NOTICES.txt; do
    [ -f "$TMP/$NAME/$file" ] || fail "$ARCHIVE has no $file"
    cp "$TMP/$NAME/$file" "$DIR/$file"
done
chmod 0755 "$DIR/fort" "$DIR/fortd"

if [ "$PROBE_LOGIN" = 1 ]; then
    # The probe image is private in v0 (RELEASING.md): pull it once by its pinned digest, so
    # `fort doctor --probe` finds it present and never needs registry credentials.
    command -v docker >/dev/null 2>&1 || fail "--probe-login needs docker"
    PROBE="$(sed -n 's/^probe *= *"\([^"]*@sha256:[0-9a-f]\{64\}\)".*/\1/p' "$DIR/release.toml")"
    [ -n "$PROBE" ] || fail "release.toml pins no probe image by digest"
    docker login ghcr.io || fail "docker login ghcr.io failed"
    docker pull "$PROBE" || fail "could not pull the pinned probe image"
fi

echo "Fort ${FORT_VERSION} is in ${DIR}. Next, as root:"
echo "  sudo ${DIR}/fort up"
