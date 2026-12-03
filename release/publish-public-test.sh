#!/usr/bin/env bash
# Tests for release/publish-public.sh's guards, run over a throwaway repository in a temp dir with its
# own exclude and forbidden lists, so nothing here names a real person or project. Each case prints one
# line; the script exits non-zero if any case fails.
#
# Usage: release/publish-public-test.sh      (SCRIPT=<path> tests another copy, for mutation checks)
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="${SCRIPT:-$here/publish-public.sh}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
repo="$tmp/private"; origin="$tmp/origin.git"; out="$tmp/out"
g() { git -C "$repo" -c user.name=t -c user.email=t@example.test "$@"; }

# A fake private repository: code that reads a kept fixture, a private folder with one kept-back file.
git init -q -b main "$repo"; mkdir -p "$repo/release" "$repo/src" "$repo/secret/keep"
cp "$script" "$repo/release/publish-public.sh"
printf 'secret/\n!secret/keep/\nrelease/private-forbidden.txt\n' > "$repo/release/public-exclude.txt"
printf 'secretcorp\nowner@example\\.test\n' > "$repo/release/private-forbidden.txt"
printf 'fn f() { let _ = std::fs::read("secret/keep/fixture.json"); }\n' > "$repo/src/lib.rs"
printf 'owner@example.test\n' > "$repo/secret/notes.md"; printf '{}\n' > "$repo/secret/keep/fixture.json"
printf '# Fort\n' > "$repo/README.md"
g add -A; g commit -qm base; base=$(g rev-parse HEAD)
git init -q --bare "$origin"; g remote add origin "$origin"; g push -q origin main; g fetch -q origin

failed=0
run() { (cd "$repo" && bash release/publish-public.sh "$@") >"$tmp/log" 2>&1; echo $?; }
reset() { g reset -q --hard "$base"; g clean -qfdx; rm -rf "$out"; }
# expect <name> <ok|fail> [text the log must contain]
expect() {
  local name=$1 want=$2 text=${3:-} rc; rc=$(run "${args[@]}")
  if [[ $want == ok && $rc -ne 0 ]] || [[ $want == fail && $rc -eq 0 ]] || [[ -n $text && $(grep -cF -- "$text" "$tmp/log") -eq 0 ]]; then
    echo "FAIL $name (exit $rc)"; sed 's/^/    /' "$tmp/log"; failed=1
  else echo "ok   $name"; fi
  reset
}
# a change on top of base, committed, so the lists and files come from the published commit
plant() { g add -A; g commit -qm plant; }

args=(--out "$out" --rev HEAD); expect clean_tree_excludes_and_keeps ok "1 kept back"
[[ -e "$out/secret/notes.md" ]] && echo "FAIL excluded path published" && failed=1
mkdir -p "$out"; run --out "$out" --rev HEAD >/dev/null
[[ ! -e "$out/secret/notes.md" && -e "$out/secret/keep/fixture.json" && ! -e "$out/release/private-forbidden.txt" ]] && echo "ok   excluded absent, keep restored, list absent" || { echo "FAIL tree contents"; failed=1; }; reset

echo x > "$repo/src/SecretCorp-plan.txt"; plant;                      expect forbidden_in_file_name fail "path: src/SecretCorp-plan.txt"
echo "see secretcorp" > "$repo/src/a.txt"; plant;                      expect forbidden_in_text fail "src/a.txt"
printf 'caf\xe9 SECRETCORP\n' > "$repo/src/b.txt"; plant;              LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8 expect forbidden_in_latin1 fail "src/b.txt"
printf 'PK\x00\x01secretcorp\x00\xff' > "$repo/src/c.bin"; plant;      expect forbidden_in_binary fail "src/c.bin"
printf 'fn g() { let _ = std::fs::read("secret/notes.md"); }\n' > "$repo/src/r.rs"; plant; expect dangling_read fail "src/r.rs -> secret/notes.md"
printf 'gone/\n' >> "$repo/release/public-exclude.txt"; plant;         expect missing_listed_path fail "gone/ is listed but not in"
printf '../..\n' >> "$repo/release/public-exclude.txt"; plant;         expect dotdot_exclude fail "exclude paths are plain"
printf '/\n' >> "$repo/release/public-exclude.txt"; plant;             expect absolute_exclude fail "exclude paths are plain"
printf '!secret/../src/\n' >> "$repo/release/public-exclude.txt"; plant; expect dotdot_keep fail "keep paths are plain"
printf '!/secret/keep/\n' >> "$repo/release/public-exclude.txt"; plant; expect absolute_keep fail "keep paths are plain"
printf '!src/\n' >> "$repo/release/public-exclude.txt"; plant;         expect keep_not_under_exclude fail "not strictly under"
printf 'a(b.txt\n' >> "$repo/release/public-exclude.txt"; echo x > "$repo/a(b.txt"; plant; expect grep_error_fails fail "could not scan"
ln -s /etc "$repo/src/link"; plant;                                    expect symlink fail "symbolic links"
# an excluded directory that is a symlink to a folder outside the tree: refused before any rm, the outside file survives
mkdir -p "$tmp/outside"; echo canary > "$tmp/outside/canary"; rm -rf "$repo/secret"; ln -s "$tmp/outside" "$repo/secret"; plant
expect symlink_at_excluded_dir fail "symbolic links"; [[ -f "$tmp/outside/canary" ]] && echo "ok   outside canary survived" || { echo "FAIL outside canary deleted"; failed=1; }

args=(--push "$origin");                                               expect push_to_private_remote fail "is the private repository"
args=(--push "file://$origin");                                        expect push_to_private_remote_other_spelling fail "names the private repository"
g remote add upstream git@github.example:Owner/Private.git
args=(--push https://github.example/owner/private);                    expect push_to_private_slug_via_ssh_remote fail "names the private repository"
g remote remove upstream
git init -q --bare "$tmp/copy.git"; g push -q "$tmp/copy.git" main
args=(--push "$tmp/copy.git");                                         expect push_to_copy_of_private fail "which the private repository also has"
git init -q --bare "$tmp/empty.git"
args=(--push "$tmp/empty.git");                                        expect push_to_empty_without_flag fail "pass --first-publish"
args=(--push "$tmp/nowhere.git");                                      expect push_to_unreachable fail "could not reach"
touch "$repo/untracked"; args=(--push "$tmp/empty.git");               expect push_with_unclean_tree fail "not clean"
args=(--push "$tmp/empty.git" --rev HEAD);                             expect push_with_rev fail "takes no --rev"
git init -q --bare "$tmp/other.git"; git clone -q "$tmp/other.git" "$tmp/otherwt" 2>/dev/null
( cd "$tmp/otherwt" && echo x > f && git add f && git -c user.name=t -c user.email=t@example.test commit -qm wip && git push -q origin HEAD:main )
args=(--push "$tmp/other.git");                                        expect push_to_foreign_repo fail "was not written by this script"
# the committed script differs from the running one: refused before anything is cloned
echo '# changed' >> "$repo/release/publish-public.sh"; plant; g push -q origin main; g fetch -q origin
git -C "$repo" show "$base:release/publish-public.sh" > "$tmp/old-script.sh"
if (cd "$repo" && bash "$tmp/old-script.sh" --push "$tmp/other.git") >"$tmp/log" 2>&1; then echo "FAIL push_with_different_script (exit 0)"; failed=1
elif grep -qF "is not the one at" "$tmp/log"; then echo "ok   push_with_different_script"
else echo "FAIL push_with_different_script"; sed 's/^/    /' "$tmp/log"; failed=1; fi
g reset -q --hard "$base"; g push -qf origin main; g fetch -q origin

# The success path: a first publish into an empty repository, a second on top that drops a removed file,
# then a run with nothing to publish.
pub="$tmp/public.git"; git init -q --bare "$pub"
p() { git -C "$pub" "$@"; }
if (cd "$repo" && bash release/publish-public.sh --push "$pub" --first-publish) >"$tmp/log" 2>&1 \
   && [[ $(p rev-list --count main) -eq 1 && "$(p log -1 --format=%s main)" == "Fort source at ${base:0:9}" ]] \
   && [[ "$(p log -1 --format=%ce main)" == release@getfort.io ]] \
   && p cat-file -e main:README.md && ! p cat-file -e main:secret/notes.md 2>/dev/null && p cat-file -e main:secret/keep/fixture.json
then echo "ok   first_publish"; else echo "FAIL first_publish"; sed 's/^/    /' "$tmp/log"; failed=1; fi
g rm -q README.md; g commit -qm "drop readme"; g push -q origin main; g fetch -q origin; second=$(g rev-parse HEAD)
if (cd "$repo" && bash release/publish-public.sh --push "$pub") >"$tmp/log" 2>&1 \
   && [[ $(p rev-list --count main) -eq 2 && "$(p log -1 --format=%s main)" == "Fort source at ${second:0:9}" ]] \
   && ! p cat-file -e main:README.md 2>/dev/null
then echo "ok   second_publish_drops_removed_file"; else echo "FAIL second_publish"; sed 's/^/    /' "$tmp/log"; failed=1; fi
if (cd "$repo" && bash release/publish-public.sh --push "$pub") >"$tmp/log" 2>&1 && grep -qF "already matches" "$tmp/log" && [[ $(p rev-list --count main) -eq 2 ]]
then echo "ok   nothing_to_publish"; else echo "FAIL nothing_to_publish"; sed 's/^/    /' "$tmp/log"; failed=1; fi

((failed == 0)) && echo "publish-public-test: all cases passed"
exit "$failed"
