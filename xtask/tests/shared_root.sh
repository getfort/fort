#!/usr/bin/env bash
# Focused SPA-510 acceptance: run only when the validation lane grants the target slot.
# contract: ARC-008 — a genuinely reused checker must see the second worktree's violation.
set -euo pipefail
if [ "$#" -ne 2 ] || [[ "$1" != /* || "$2" != /* ]]; then
  echo "usage: bash xtask/tests/shared_root.sh /absolute/fix-worktree /absolute/owned-target" >&2
  exit 2
fi
repo="$1"
target="$2"
cargo="${CARGO:-cargo}"
head=$(git -C "$repo" rev-parse HEAD)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/fort-shared-root.XXXXXX")
scratch=$(cd "$scratch" && pwd -P)
trap 'rm -rf "$scratch"' EXIT
git clone -q --shared --no-checkout "$repo" "$scratch/repo"
git -C "$scratch/repo" worktree add -q --detach "$scratch/a" "$head"
git -C "$scratch/repo" worktree add -q --detach "$scratch/b" "$head"
(cd "$scratch/a" && CARGO_TARGET_DIR="$target" "$cargo" run --locked -p xtask --message-format=json -- check-size) >"$scratch/a.json" 2>"$scratch/a.err"
python3 - "$scratch" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
artifacts = [json.loads(line) for line in (root/'a.json').read_text().splitlines() if line.startswith('{')]
artifact = next(a for a in reversed(artifacts) if a.get('reason') == 'compiler-artifact' and a.get('executable') and a['target']['name'] == 'xtask')
path = pathlib.Path(artifact['executable'])
(root/'first.json').write_text(json.dumps({'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}))
(root/'b/crates/fort-core/src/spa510_second_root_only.rs').write_text('const _: () = ();\n' * 501)
PY
if (cd "$scratch/b" && CARGO_TARGET_DIR="$target" "$cargo" run --locked -p xtask --message-format=json -- check-size) >"$scratch/b.json" 2>"$scratch/b.err"; then
  echo "second-worktree violation was missed" >&2
  exit 1
fi
python3 - "$scratch" "$head" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
first = json.loads((root/'first.json').read_text())
artifacts = [json.loads(line) for line in (root/'b.json').read_text().splitlines() if line.startswith('{')]
artifact = next(a for a in reversed(artifacts) if a.get('reason') == 'compiler-artifact' and a.get('executable') and a['target']['name'] == 'xtask')
assert artifact['fresh'], 'Cargo recompiled xtask: reuse was not proved'
assert artifact['executable'] == first['path'], 'a different checker artifact was used'
assert hashlib.sha256(pathlib.Path(first['path']).read_bytes()).hexdigest() == first['sha256'], 'checker changed between invocations'
error = (root/'b.err').read_text()
assert 'ARC-008' in error and 'spa510_second_root_only.rs' in error, error
assert f"xtask: workspace {root/'b'}" in error, error
print(json.dumps({'head': sys.argv[2], 'binary': first['path'], 'sha256': first['sha256'], 'second_xtask_fresh': True, 'second_root_violation_detected': True}))
PY
if (cd "$scratch/b" && CARGO_TARGET_DIR="$target" "$cargo" xtask check-size) >"$scratch/alias.out" 2>"$scratch/alias.err"; then
  echo "cargo alias missed the second-worktree violation" >&2
  exit 1
fi
grep -q 'ARC-008.*spa510_second_root_only.rs' "$scratch/alias.err"
if (cd "$scratch/a" && CARGO_TARGET_DIR="$target" "$cargo" run --locked --manifest-path "$scratch/b/xtask/Cargo.toml" -p xtask -- check-size) >"$scratch/manifest.out" 2>"$scratch/manifest.err"; then
  echo "explicit manifest selection missed the second-worktree violation" >&2
  exit 1
fi
grep -q 'ARC-008.*spa510_second_root_only.rs' "$scratch/manifest.err"
rm "$scratch/b/crates/fort-core/src/spa510_second_root_only.rs"
python3 - "$scratch/a" <<'PY'
import pathlib, sys
(pathlib.Path(sys.argv[1])/'crates/fort-core/src/spa510_first_root_only.rs').write_text('const _: () = ();\n' * 501)
PY
(cd "$scratch/b" && CARGO_TARGET_DIR="$target" "$cargo" xtask check-size) >"$scratch/clean.out" 2>"$scratch/clean.err"
echo "PASS: reused Cargo artifact, alias, explicit manifest and second-root clean/first-root-failing cases"
