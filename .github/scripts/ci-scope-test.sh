#!/usr/bin/env bash
# Regression tests for ci-scope.sh (SPA-448). Builds a throwaway git repo and checks each case.
# Each skip case also asserts that a nearby change does NOT skip, so a scope that always skips fails.
set -euo pipefail
scope="$(cd "$(dirname "$0")" && pwd)/ci-scope.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q -b main .
git config user.email t@example.invalid; git config user.name t
mkdir -p crates/a/src docs/design
echo 'const D: &str = include_str!("../../../docs/design/read-by-test.md");' > crates/a/src/lib.rs
echo doc > docs/design/read-by-test.md; echo doc > docs/notes.md; echo readme > README.md
echo crate > crates/a/README.md
git add -A; git commit -q -m base; base="$(git rev-parse HEAD)"

fail=0
check() { # name expected event arch base-sha (changes applied by the caller on a fresh branch)
  git add -A; git commit -q -m "$1" --allow-empty
  local got; got="$(bash "$scope" "$3" "$4" "$5" "$(git rev-parse HEAD)" 2>/dev/null)"
  if [ "$got" = "run=$2" ]; then echo "ok   $1"; else echo "FAIL $1: wanted run=$2, got $got"; fail=1; fi
  git checkout -q main; git branch -q -D t 2>/dev/null || true
}
case_() { git checkout -q -b t "$base"; }

case_; echo x >> docs/notes.md;                         check docs_only_pr_skips false pull_request x86_64 "$base"
case_; echo x >> README.md;                             check top_level_md_skips false pull_request x86_64 "$base"
case_; echo x >> docs/notes.md;                         check docs_only_push_builds true push x86_64 "$base"
case_; echo x >> crates/a/src/lib.rs;                   check arm64_pr_skips_code false pull_request arm64 "$base"
case_; echo x >> crates/a/src/lib.rs;                   check x86_64_pr_builds_same_code true pull_request x86_64 "$base"
case_; echo x >> crates/a/src/lib.rs;                   check arm64_push_builds true push arm64 "$base"
case_; echo x >> docs/design/read-by-test.md;           check doc_read_by_a_test_builds true pull_request x86_64 "$base"
case_; git mv docs/design/read-by-test.md docs/moved.md; check rename_of_a_read_doc_builds true pull_request x86_64 "$base"
case_; echo x >> crates/a/README.md;                    check crate_markdown_builds true pull_request x86_64 "$base"
case_; echo x >> docs/notes.md; echo x >> crates/a/src/lib.rs; check docs_plus_code_builds true pull_request x86_64 "$base"
case_;                                                  check empty_diff_builds true pull_request x86_64 "$base"
case_; echo x >> docs/notes.md;                         check missing_base_builds true pull_request x86_64 ""
case_; echo x >> docs/notes.md;                         check unknown_base_builds true pull_request x86_64 0123456789abcdef0123456789abcdef01234567
# Fault injection: the doc-reference scan errors (exit 2) mid-loop, so the scope must build.
git() { if [ "${1:-}" = grep ]; then return 2; fi; command git "$@"; }
export -f git
case_; echo x >> docs/notes.md;                         check ref_scan_error_builds true pull_request x86_64 "$base"
unset -f git
exit $fail
