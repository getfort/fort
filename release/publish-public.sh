#!/usr/bin/env bash
# Builds the public copy of Fort's source from a commit of the private repository.
#
#   release/publish-public.sh --out DIR [--rev REV] [--allow-missing]
#       write the filtered tree to DIR, which must not exist or must be empty (dry run)
#   release/publish-public.sh --push URL [--first-publish]
#       commit the filtered tree on the public repository's main and push; REV must be origin/main
#
# The public repository carries one commit per publish and none of the private history. Paths in
# release/public-exclude.txt are left out (a "!path" line keeps a path a line above excludes, for the
# files kept tests read), and the run fails if any file that remains matches a
# pattern in release/private-forbidden.txt (both read from the commit being published). It also
# fails if a listed path is missing (a renamed private folder would otherwise be published), if
# the push target is the private repository, or if the public repository cannot be cloned, unless
# the matching flag says that is expected.
set -euo pipefail
export LC_ALL=C   # every text tool below works byte by byte; the patterns are ASCII

usage() { sed -n '2,15p' "$0"; exit 2; }
OUT=""; PUSH=""; REV="origin/main"; ALLOW_MISSING=0; FIRST=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --push) PUSH="$2"; shift 2 ;;
    --rev) REV="$2"; shift 2 ;;
    --allow-missing) ALLOW_MISSING=1; shift ;;
    --first-publish) FIRST=1; shift ;;
    *) usage ;;
  esac
done
[[ -n "$OUT" || -n "$PUSH" ]] || usage

fail() { echo "FAILED: $*" >&2; exit 1; }
[[ -z "$PUSH" || "$REV" == origin/main ]] || fail "--push takes no --rev: it publishes origin/main"

ROOT=$(git rev-parse --show-toplevel)
[[ -z "$PUSH" ]] || git -C "$ROOT" fetch -q origin main   # so origin/main below is current, not a stale local ref
SHA=$(git -C "$ROOT" rev-parse --verify "$REV^{commit}") || fail "unknown revision $REV"
SHORT=${SHA:0:9}

if [[ -n "$PUSH" ]]; then
  [[ -z "$(git -C "$ROOT" status --porcelain)" ]] || fail "the working tree is not clean"
  cmp -s <(git -C "$ROOT" show "$SHA:release/publish-public.sh") "${BASH_SOURCE[0]}" \
    || fail "the running script is not the one at $SHORT; check out origin/main first"
  # owner/name of a repository URL, lowercased, without .git: both sides are normalised the same way.
  slug() { printf '%s\n' "$1" | sed -E 's#/+$##; s#^.*[:/]([^/]+/[^/]+)$#\1#; s#\.git$##' | tr '[:upper:]' '[:lower:]'; }
  TARGET=$(slug "$PUSH")
  for r in $(git -C "$ROOT" remote); do
    url=$(git -C "$ROOT" remote get-url "$r")
    [[ "$PUSH" != "$url" ]] || fail "$PUSH is the private repository (remote $r)"
    [[ "$TARGET" != "$(slug "$url")" ]] || fail "$PUSH names the private repository ($TARGET, remote $r)"
  done
fi

if [[ -n "$OUT" ]]; then
  if [[ -e "$OUT" ]]; then
    [[ -d "$OUT" && -z "$(ls -A "$OUT")" ]] || fail "$OUT exists and is not an empty directory"
  fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"; mkdir -p "$TREE"
git -C "$ROOT" archive --format=tar "$SHA" | tar -x -C "$TREE"

# Both lists come from the commit being published.
EXCLUDE=$(git -C "$ROOT" show "$SHA:release/public-exclude.txt" 2>/dev/null | grep -vE '^\s*(#|$)') || fail "release/public-exclude.txt is missing from $SHORT"
FORBIDDEN=$(git -C "$ROOT" show "$SHA:release/private-forbidden.txt" 2>/dev/null | grep -vE '^\s*(#|$)') || fail "release/private-forbidden.txt is missing from $SHORT"
[[ -n "$EXCLUDE" && -n "$FORBIDDEN" ]] || fail "an empty list in $SHORT"

# Paths are listed relative to the tree from inside it, so a strange TMPDIR cannot break the matching.
# A listing error is a failure, never "nothing found". No symlinks anywhere in the archive, before any
# path is removed: rm -rf through a link would reach outside the tree, grep does not follow links, and a
# target path could name anything.
set +e
links=$(cd "$TREE" && find . -mindepth 1 -type l | sed 's#^\./##'); lrc=$?
set -e
[[ $lrc -eq 0 ]] || fail "could not list the tree (find exit $lrc)"
if [[ -n "$links" ]]; then
  printf 'FAILED: symbolic links in the public tree:\n%s\n' "$links" >&2; exit 1
fi

excluded=0; kept_back=0; excluded_dirs=""
while IFS= read -r line; do
  if [[ "$line" == !* ]]; then
    keep=${line#!}; under=0
    [[ "$keep" != /* && ! "$keep" =~ (^|/)\.\.?(/|$) && "$keep" != *//* ]] || fail "!$keep: keep paths are plain, relative, without . or .. segments"
    while IFS= read -r d; do [[ -z "$d" || "$keep" == "$d" || "$keep" != "$d"* ]] || under=1; done <<<"$excluded_dirs"
    [[ $under -eq 1 ]] || fail "!$keep is not strictly under a directory excluded above it"
    git -C "$ROOT" archive --format=tar "$SHA" -- ":(literal)$keep" 2>/dev/null | tar -x -C "$TREE" \
      || fail "!$keep is listed but not in $SHORT"
    kept_back=$((kept_back+1))
  elif [[ "$line" == /* || "$line" =~ (^|/)\.\.?(/|$) || "$line" == *//* ]]; then
    fail "$line: exclude paths are plain, relative, without . or .. segments"
  elif [[ -e "$TREE/$line" ]]; then
    rm -rf "${TREE:?}/$line"; excluded=$((excluded+1))
    [[ "$line" != */ ]] || excluded_dirs+="$line"$'\n'
  elif [[ $ALLOW_MISSING -eq 1 ]]; then
    echo "note: $line is not in $SHORT"
  else
    fail "$line is listed but not in $SHORT (renamed? pass --allow-missing if that is expected)"
  fi
done <<<"$EXCLUDE"

# Kept code must not read a file the public copy lacks, or the public copy fails its own tests. This is a
# best-effort check for literal reads: on non-comment lines of code and config files, every file-shaped
# token under an excluded directory, and every excluded file named exactly. A path built at run time is
# not seen. Prose, comments and data files may still mention an excluded path. Rust attributes (#[...],
# #![...]) are code, not comments.
esc() { sed -E 's#[.]#\\.#g'; }
DIRS=$(grep -v '^!' <<<"$EXCLUDE" | grep '/$' | sed -E 's#/$##' | esc | paste -sd'|' -)
FILES=$(grep -v '^!' <<<"$EXCLUDE" | grep -v '/$' | esc | paste -sd'|' -)
LEAD='(^|[^A-Za-z0-9_.-])'   # a slash may precede a path (../../x, "$ROOT/x"); a word character or - may not (myspike/, fort-research/)
TOKEN="$LEAD((($DIRS)(/[A-Za-z0-9_.-]+)*\\.[A-Za-z0-9]+)|($FILES))([^A-Za-z0-9_./-]|\$)"
dangling=""
while IFS= read -r f; do
  # This script names release/private-forbidden.txt, which it reads from the private commit, never from the
  # copy; its test names the file to write a throwaway repository's own copy. Neither reads it from the tree.
  [[ "$f" != release/publish-public.sh && "$f" != release/publish-public-test.sh ]] || continue
  if [[ "$f" == *.py ]]; then
    body=$(awk '/"""/ { n = gsub(/"""/, "&"); if (n % 2 == 1) { inside = !inside; next } ; if (inside) next } !inside' "$TREE/$f")
  else
    body=$(cat "$TREE/$f")
  fi
  case "$f" in
    *.rs|*.ts|*.tsx|*.js) comment='^\s*(//|/\*|\*)|^\s*#([^[!]|$)' ;;   # #[...] and #![...] are Rust attributes
    *)                    comment='^\s*#' ;;                              # shell, YAML, TOML, HCL, Python, Dockerfile
  esac
  set +e
  refs=$(grep -vE "$comment" <<<"$body" | grep -oE "$TOKEN" | sed -E 's#^[^A-Za-z0-9_.-]*##; s#[^A-Za-z0-9_./-]$##' | sort -u); rrc=$?
  set -e
  [[ $rrc -le 1 ]] || fail "grep could not scan $f for reads (exit $rrc)"   # 1 = no reference, fine; 2+ = error
  [[ $rrc -eq 0 ]] || continue
  while IFS= read -r ref; do
    [[ -z "$ref" || -e "$TREE/$ref" ]] || dangling+="$f -> $ref"$'\n'
  done <<<"$refs"
done < <(cd "$TREE" && find . -type f \( -name '*.rs' -o -name '*.py' -o -name '*.sh' -o -name '*.ts' -o -name '*.tsx' -o -name '*.js' -o -name '*.yml' -o -name '*.yaml' -o -name '*.toml' -o -name '*.hcl' -o -name '*.tf' -o -name '*.tftpl' -o -name 'Dockerfile' \) | sed 's#^\./##')
if [[ -n "$dangling" ]]; then
  printf 'FAILED: kept code reads paths the public copy lacks (keep them with a "!path" line, or exclude the reader):\n%s' "$dangling" >&2; exit 1
fi

set +e
names=$(cd "$TREE" && find . -mindepth 1 | sed 's#^\./##'); frc=$?
set -e
[[ $frc -eq 0 ]] || fail "could not list the tree (find exit $frc)"

# Every remaining path name and file content, binaries included (-a), case-insensitively (-i), against
# every pattern, byte by byte (LC_ALL=C above, so a line that is not valid UTF-8 is still matched; the
# patterns are ASCII). Not covered: text stored as UTF-16 or inside compressed data (archives, compressed image
# chunks); keep such files out of the public copy or expand them before publishing.
# grep exit codes: 0 hits, 1 clean, anything else an error, which also fails.
PATTERN=$(printf '%s\n' "$FORBIDDEN" | paste -sd'|' -)
set +e
namehits=$(grep -aiE -e "$PATTERN" <<<"$names"); nrc=$?
hits=$(cd "$TREE" && grep -rlaiE -e "$PATTERN" . | sed 's#^\./##'); rc=$?
set -e
[[ $nrc -eq 1 || $nrc -eq 0 ]] || fail "grep could not read the path list (exit $nrc)"
[[ $rc -eq 1 || $rc -eq 0 ]] || fail "grep could not read the tree (exit $rc)"
if [[ $nrc -eq 0 || $rc -eq 0 ]]; then
  echo "FAILED: forbidden identifiers in the public tree:" >&2
  [[ $nrc -ne 0 ]] || printf '%s\n' "$namehits" | sed 's/^/path: /' >&2
  if [[ $rc -eq 0 ]]; then
    while IFS= read -r f; do
      { grep -naiE -e "$PATTERN" "$TREE/$f" | cut -c1-160 | head -5 || true; } | awk -v p="$f" '{ print p ":" $0 }' >&2
    done <<<"$hits"
  fi
  exit 1
fi

kept=$(find "$TREE" -type f | wc -l | tr -d ' ')
echo "public tree from $SHORT: $kept files kept, $excluded excluded paths ($kept_back kept back), forbidden identifiers: none, no dangling literal file reads found"

if [[ -n "$OUT" ]]; then
  mkdir -p "$OUT"; cp -R "$TREE"/. "$OUT"/; echo "written to $OUT"
fi

if [[ -n "$PUSH" ]]; then
  PUB="$WORK/public"
  # Reach the target first: an unreachable URL is an error, an empty repository (no main) needs --first-publish.
  set +e; git ls-remote --exit-code "$PUSH" refs/heads/main >/dev/null 2>&1; lrc=$?; set -e
  case $lrc in
    0) git clone -q --depth 1 --branch main "$PUSH" "$PUB" || fail "could not clone $PUSH" ;;
    2) [[ $FIRST -eq 1 ]] || fail "$PUSH has no main branch (pass --first-publish for an empty repository)"
       git init -q -b main "$PUB"; git -C "$PUB" remote add origin "$PUSH" ;;
    *) fail "could not reach $PUSH (git ls-remote exit $lrc)" ;;
  esac
  # The target must be a repository this script made: its main is empty (first publish) or its last
  # commit carries this script's subject and committer. Anything else, the private repository under
  # another name included, is refused.
  if pubhead=$(git -C "$PUB" rev-parse --verify -q HEAD); then
    ! git -C "$ROOT" cat-file -e "$pubhead^{commit}" 2>/dev/null || fail "$PUSH holds commit ${pubhead:0:9}, which the private repository also has"
    subject=$(git -C "$PUB" log -1 --format=%s); committer=$(git -C "$PUB" log -1 --format=%ce)
    [[ "$subject" =~ ^Fort\ source\ at\ [0-9a-f]{9}$ && "$committer" == "release@getfort.io" ]] \
      || fail "$PUSH was not written by this script (last commit \"$subject\" by $committer)"
  fi
  find "$PUB" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  cp -R "$TREE"/. "$PUB"/
  git -C "$PUB" add -A -f
  if git -C "$PUB" diff --cached --quiet; then echo "public repository already matches $SHORT; nothing to push"; exit 0; fi
  env GIT_AUTHOR_NAME="Fort release" GIT_AUTHOR_EMAIL="release@getfort.io" \
      GIT_COMMITTER_NAME="Fort release" GIT_COMMITTER_EMAIL="release@getfort.io" \
      git -C "$PUB" commit -q -m "Fort source at $SHORT" -m "Published from the private repository, commit $SHA, by release/publish-public.sh."
  git -C "$PUB" push -q origin main
  echo "pushed $SHORT to $PUSH"
fi
