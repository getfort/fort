#!/usr/bin/env bash
# sre_002_image_lint — contract: SRE-002. The agent image runs as uid 10001, contains no kubectl,
# cloud CLI, curl or wget, and its entrypoint is the one binary the policy lists (a real file).
# Usage: lint_image.sh [image]   (without an image, builds examples/sre/agent first)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
binary=/usr/local/bin/python3.12
image="${1:-fort-examples/sre-agent:lint}"
fail() { echo "sre_002_image_lint: FAIL: $*" >&2; exit 1; }

[ $# -ge 1 ] || docker build -q -t "$image" "$here" >/dev/null

user="$(docker image inspect -f '{{.Config.User}}' "$image")"
[ "$user" = "10001:10001" ] || fail "image user is '$user', want 10001:10001"
entry="$(docker image inspect -f '{{json .Config.Entrypoint}}' "$image")"
[ "$entry" = "[\"$binary\",\"-m\",\"sre_agent\"]" ] || fail "entrypoint is $entry"

# As the image user: the process identity and the interpreter.
docker run --rm --network none --entrypoint "$binary" "$image" -I -c '
import os, sys
if (os.getuid(), os.getgid()) != (10001, 10001):
    sys.exit(f"runs as {os.getuid()}:{os.getgid()}")
if os.path.islink(sys.argv[1]) or not os.access(sys.argv[1], os.X_OK):
    sys.exit(f"{sys.argv[1]} is not a real executable")
' "$binary" || fail "process identity"

# As root, so no directory is skipped: banned tools anywhere in the filesystem, and cloud/k8s SDKs.
docker run --rm --network none --user 0:0 --entrypoint "$binary" "$image" -I -c '
import importlib.metadata, os, re, sys
banned = re.compile(r"^(kubectl|curl|wget|httpx2?|aws|gcloud|gsutil|az|helm|oc|eksctl|busybox)([-._][0-9a-z.]*)?$")
problems = []
def unreadable(e): problems.append(f"unreadable: {e.filename}")
for d, dirs, files in os.walk("/", onerror=unreadable):
    if d == "/":
        dirs[:] = [x for x in dirs if x not in ("proc", "sys", "dev")]
    problems += [os.path.join(d, f) for f in files if banned.match(f)]
sdk = re.compile(r"^(boto3|botocore|awscli|kubernetes|google-cloud-.*|azure-.*)$")
problems += [f"python package {n}" for d in importlib.metadata.distributions() if sdk.match(n := d.metadata["Name"].lower())]
if problems:
    sys.exit("\n".join(problems))
' || fail "image contents"

# The policy (M17c) must list exactly this one binary.
policy="$here/../policy/projects/sre/agents/sre-agent.yaml"
if [ -f "$policy" ]; then
  [ "$(grep -E '^binaries:' "$policy")" = "binaries: [\"$binary\"]" ] || fail "$policy must list only $binary"
else
  echo "sre_002_image_lint: note: $policy not present yet (M17c); policy check skipped"
fi
echo "sre_002_image_lint: PASS ($image)"
