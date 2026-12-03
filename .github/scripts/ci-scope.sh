#!/usr/bin/env bash
# What ci.yml's `rust (…)` leg builds (SPA-448). Usage: ci-scope.sh <event> <arch> <base-sha> <head-sha>
# Prints `run=true` or `run=false` on stdout, and the reason for a skip on stderr. Push to main
# builds everything. On a pull request the arm64 leg skips (arm64 runs after merge, owner, SPA-405),
# and the x86_64 leg skips only when every changed path, with renames split into their old and
# new paths, is under docs/ or a top-level *.md, and no tracked *.rs file names it (four design
# docs are read by tests). Any doubt or error answers run=true.
set -u
event=$1 arch=$2 base=$3 head=$4

decide() {
  [ "$event" = pull_request ] || { echo true; return; }
  if [ "$arch" = arm64 ]; then
    echo "arm64: built and tested after merge to main (SPA-405), not on pull requests." >&2
    echo false; return
  fi
  [ -n "$base" ] || { echo true; return; }
  if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    git fetch --no-tags --depth=1 origin "$base" >/dev/null 2>&1 || { echo true; return; }
  fi
  local files f rc seen=0 paths
  files="$(git diff --no-renames --name-only "$base" "$head" 2>/dev/null)" || { echo true; return; }
  [ -n "$files" ] || { echo true; return; }
  # Split on newlines only, with globbing off; no temporary storage that could fail mid-loop.
  local IFS=$'\n'; set -f; paths=($files); set +f
  for f in "${paths[@]}"; do
    seen=$((seen + 1))
    case "$f" in
      docs/*) ;;
      */*) echo true; return ;;
      *.md) ;;
      *) echo true; return ;;
    esac
    # 0: a Rust file names this doc, so the tests need it; 1: none does; anything else: an error.
    git grep -q -F -e "$f" -- '*.rs' 2>/dev/null; rc=$?
    [ "$rc" -eq 1 ] || { echo true; return; }
  done
  # The loop must have looked at every path, or the answer is to build.
  [ "$seen" -gt 0 ] && [ "$seen" -eq "${#paths[@]}" ] || { echo true; return; }
  { echo "Docs-only change: Rust build and tests skipped (SPA-448). Files:"; echo "$files"; } >&2
  echo false
}

echo "run=$(decide)"
