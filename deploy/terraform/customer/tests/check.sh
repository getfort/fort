#!/usr/bin/env bash
# Offline checks only: terraform test uses mock providers and creates no cloud resources.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
python3 -m unittest discover -s "$root/tests" -v
# Terraform fills the placeholders before Bash sees the script, so check it with them filled.
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
sed -E 's/\$\{[a-z_0-9]+\}/x/g' "$root/shared/bootstrap.sh.tftpl" > "$rendered"
shellcheck -s bash "$rendered" "$0"
terraform fmt -check -recursive "$root"
for cloud in shared aws gcp oci; do
  terraform -chdir="$root/$cloud" init -backend=false -input=false -lockfile=readonly
  terraform -chdir="$root/$cloud" validate -no-color
  terraform -chdir="$root/$cloud" test -no-color
done
