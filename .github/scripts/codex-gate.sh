#!/usr/bin/env bash
# codex-gate: turns Codex's PR review into a merge decision (AGENTS.md "Review model").
#
# Runs from the base branch only (pull_request_target, issue_comment, workflow_dispatch
# from main), never from PR code, so a PR cannot change the rules that judge it. It reads
# GitHub state through the API and never checks out the PR. Any error marks the head
# commit `error`, so a failure never leaves an older `success` in place.
#
# Usage: codex-gate.sh <pr-number>
# Env:   GH_TOKEN, GITHUB_REPOSITORY, optional SLACK_WEBHOOK_URL (alerts #fort-coding-alerts when
#        a PR starts needing the owner), optional DRY_RUN=1 (print the decision, change nothing).
set -euo pipefail

pr="${1:?pr number}"
[[ "$pr" =~ ^[0-9]+$ ]] || { echo "not a PR number: $pr" >&2; exit 2; }
repo="${GITHUB_REPOSITORY:?}"
owner_login="thenashef"
# Final reviews run on the owner's Mac with a model the owner pins (fort-codex-local-review for
# Astra, fort-fable-local-review for Fable) and are posted by the fort-reviewer app, whose key only
# that Mac holds. Only these models count, matched exactly; any other model leaves the PR waiting.
reviewer_login="fort-reviewer[bot]"
review_models=("gpt-6-astra" "claude-fable-5-2")
max_rounds=12 # code-review rounds with findings before the owner decides (AGENTS.md "How cards run")
# arm64 is not required on PRs (SPA-405): ci.yml runs it only after merge, from the follow-up PR.
required_checks=("rust (x86_64)" "cargo deny" "check")

# Tier A (AGENTS.md "Review model"): paths as extended regexes, and cards by id.
tier_a_paths='^(\.github/|\.cargo/|deny\.toml$|rust-toolchain\.toml$|clippy\.toml$|rustfmt\.toml$|Cargo\.toml$|xtask/|crates/fort-warden-[^/]+/|crates/fort-store/migrations/|crates/fort-config/src/manifest\.rs$|docs/CONTRACTS\.md$|docs/design/RESOLUTIONS\.md$|AGENTS\.md$|CLAUDE\.md$|docs/review/)'
# A split card (M12a1, M05d2b) keeps its parent's tier: the optional suffix is the split.
tier_a_cards='^(M0[2-5][a-z]|M09a|M03d|M07b|M07c|M12a|M12c|M14a|M15c|M16b|M18d|M20a|M01c|M01d|M01e|M01h|M01m|M01n|M01o|M00)([0-9][a-z]?)?$'

api() { gh api -H "Accept: application/vnd.github+json" "$@"; }
pages() { gh api --paginate -H "Accept: application/vnd.github+json" "$@" | jq -s 'add // []'; }

head=""
url=""
set_status() { # state description
  echo "#$pr ${head:0:7} -> $1: $2"
  [[ "${DRY_RUN:-}" == "1" || -z "$head" ]] && return 0
  api -X POST "repos/$repo/statuses/$head" -f state="$1" -f context="codex-gate" \
    -f description="${2:0:140}" -f target_url="$url" >/dev/null
}
label() { # add|remove, best effort: the status is what blocks, not the label
  [[ "${DRY_RUN:-}" == "1" ]] && { echo "  label needs-owner: $1"; return 0; }
  if [[ "$1" == add ]]; then
    api -X POST "repos/$repo/issues/$pr/labels" -f "labels[]=needs-owner" >/dev/null 2>&1 || true
  else
    api -X DELETE "repos/$repo/issues/$pr/labels/needs-owner" >/dev/null 2>&1 || true
  fi
}
# Command values are validated separately from untrusted display text. This only
# renders an owner action; agents and the notification transport never execute it.
owner_comment_command() {
  [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && "$owner_login" =~ ^[A-Za-z0-9-]+$ \
    && "$pr" =~ ^[0-9]+$ && "$head" =~ ^[0-9a-f]{40}$ ]] || return 1
  cat <<COMMAND
(
  unset GH_TOKEN GITHUB_TOKEN
  fort_gh=/opt/homebrew/bin/gh
  fort_login=\$("\$fort_gh" api user --jq .login) || {
    printf '%s\\n' 'Refused: personal GitHub identity lookup failed.' >&2; exit 1
  }
  if [ "\$fort_login" != '$owner_login' ]; then
    printf '%s\\n' 'Refused: use the owner personal GitHub login.' >&2; exit 1
  fi
  fort_head=\$("\$fort_gh" pr view '$pr' --repo '$repo' --json headRefOid --jq .headRefOid) || {
    printf '%s\\n' 'Refused: PR head lookup failed.' >&2; exit 1
  }
  if [ "\$fort_head" != '$head' ]; then
    printf '%s\\n' 'Refused: PR head changed; open the current PR brief.' >&2; exit 1
  fi
  "\$fort_gh" pr comment '$pr' --repo '$repo' --body 'Approved at $head'
)
COMMAND
}
notify() { # reason, optional kind: one alert when a PR first needs the owner
  [[ -n "${SLACK_WEBHOOK_URL:-}" ]] || return 0
  [[ "$already_needs_owner" == "true" ]] && return 0
  local text brief command action="" payload
  brief="$(jq -r --arg n "$pr" '
    [.[] | select((.body // "") | test("(^|\\n)(\\[session [^]]+\\]\\s*)?(#{1,6} )?What PR #" + $n + " actually contains(\\r?\\n|$)"))
     | .html_url | select(type == "string" and length > 0)] | first // ""' <<<"$comments")"
  if [[ "${2:-generic}" == tier-a ]]; then
    if command="$(owner_comment_command)"; then
      # shellcheck disable=SC2016 # Literal command fences, not shell substitutions.
      action="$(printf '\nExact approval comment:\nApproved at %s\n\nRun with your personal GitHub login:\n```\n%s\n```' "$head" "$command")"
    else
      action=$'\nCommand unavailable: invalid approval context; open the PR for the current exact head.'
    fi
  fi
  text="$(jq -rn --arg t "$(jq -r .title <<<"$pr_json")" --arg r "$1" --arg u "$url" \
    --arg b "$brief" --arg h "$head" --arg n "$pr" --arg a "$action" '
    def display: gsub("[\\r\\n`]"; " ") | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;");
    "Fort needs you on PR #\($n): \($t | display)\nHead: \($h | display)\n\($r | display)\n<\($u)|Open the PR>\n" +
    (if $b == "" then "Owner brief not found; use the PR conversation above."
     else "<\($b)|Read the owner brief>" end) + $a')"
  payload="$(jq -cn --arg t "$text" '{text: $t}')"
  if [[ "${DRY_RUN:-}" == "1" ]]; then echo "  slack-payload: $payload"; return 0; fi
  curl -fsS -X POST -H 'Content-Type: application/json' --data "$payload" \
    "$SLACK_WEBHOOK_URL" >/dev/null 2>&1 || true
}
block() { label add; notify "$2"; set_status "$1" "$2"; exit 0; }
on_error() { local rc=$?; trap - ERR; set_status error "codex-gate could not evaluate this PR (exit $rc)" || true; exit "$rc"; }
trap on_error ERR

pr_json="$(api "repos/$repo/pulls/$pr")"
[[ "$(jq -r .state <<<"$pr_json")" == "open" ]] || { echo "#$pr is closed; nothing to do"; exit 0; }
head="$(jq -r .head.sha <<<"$pr_json")"
url="$(jq -r .html_url <<<"$pr_json")"
already_needs_owner="$(jq -r '[.labels[].name] | index("needs-owner") != null' <<<"$pr_json")"

if [[ "$(jq -r .draft <<<"$pr_json")" == "true" ]]; then
  set_status pending "Draft: gate 3 starts when the PR is marked ready"
  exit 0
fi

comments="$(pages "repos/$repo/issues/$pr/comments?per_page=100")"
reviews="$(pages "repos/$repo/pulls/$pr/reviews?per_page=100")"
files_json="$(pages "repos/$repo/pulls/$pr/files?per_page=100")"
files="$(jq -r '.[] | .filename, (.previous_filename // empty)' <<<"$files_json")"
# A PR that edits any card's **Review tier** line in the build plan is Tier A (AGENTS.md "Review model").
tier_change="$(jq -r '[.[] | select(.filename == "docs/build-plan.md") | (.patch // "") | split("\n")[]
  | select(test("^[-+].*\\*\\*Review tier"))] | length' <<<"$files_json")"

# The card: from the title, the branch name (m06-a-...) and any docs/plans/<ID>/ folder.
# Card ids are M<NN>, a letter, then an optional split suffix: M06a, M12a1, M12b2a.
title_card="$(jq -r .title <<<"$pr_json" | grep -oE '^M[0-9]{2}[a-z]?([0-9][a-z]?)?\b' || true)"
branch_card="$(jq -r .head.ref <<<"$pr_json" | sed -nE 's/^m([0-9]{2})-([a-z]?([0-9][a-z]?)?)(-.*)?$/M\1\2/p')"
plan_cards="$(sed -nE 's#^docs/plans/(M[0-9]{2}[a-z]?([0-9][a-z]?)?)/.*#\1#p' <<<"$files" | sort -u)"
cards="$(printf '%s\n' "$title_card" "$branch_card" "$plan_cards" | grep -v '^$' | sort -u || true)"

# Owner answers: typed by the owner on GitHub, so not posted through any app (cloud agents
# post as the owner via the Claude app and carry its mark), with no session prefix.
# shellcheck disable=SC2016 # jq variables, expanded by jq
owner_says='select(.user.login == $o and .performed_via_github_app == null and (.body | startswith("[session") | not))'

# 1. Escalations: a session's OWNER DECISION NEEDED without a later "Decision:" from the owner.
# An edited comment counts from its last edit, so editing an old comment can't reuse an older answer.
last_ask="$(jq -r '[.[] | select(.body | test("^\\[session [^]]+\\] OWNER DECISION NEEDED:")) | .updated_at] | max // ""' <<<"$comments")"
if [[ -n "$last_ask" ]]; then
  answered="$(jq -r --arg o "$owner_login" --arg t "$last_ask" \
    "[.[] | $owner_says | select(.created_at > \$t and (.body | test(\"^\\\\s*Decision:\"; \"i\")))] | length" <<<"$comments")"
  [[ "$answered" != "0" ]] || block failure "Waiting on the owner: reply starting 'Decision:' to OWNER DECISION NEEDED"
fi

# 2. Final gate-3 reviews, as fort-reviewer posted them: a marker line
# `<!-- fort-codex-review:v1 {"sha","gate","model","verdict","blocking"} -->`. Only reviews whose
# model is a string exactly equal to a pinned one count.
models_json="$(jq -cn '$ARGS.positional' --args "${review_models[@]}")"
code_reviews="$(jq -c --arg r "$reviewer_login" --argjson models "$models_json" '
  [.[] | select(.user.login == $r) | .created_at as $at
   | (.body | capture("^<!-- fort-codex-review:v1 (?<j>\\{[^\\n]*\\}) -->") | .j | fromjson)?
   | select(.gate == "code" and (.model | type) == "string" and (.model as $m | any($models[]; . == $m)))
   | . + {at: $at}]' <<<"$comments")"
# The verdict at the head: for each model with a counting review there, every review at that model's
# latest time must be clean (a same-second tie fails closed), so one model's clean review never
# clears another model's findings at the same head. No counting review at the head: waiting.
verdict="$(jq -r --arg h "$head" '
  [.[] | select(.sha == $h)]
  | if length == 0 then "waiting"
    elif (group_by(.model) | all(.[]; (map(.at) | max) as $t
          | all(.[] | select(.at == $t); .verdict == "clean" and .blocking == 0))) then "clean"
    else "findings" end' <<<"$code_reviews")"
waiting="Waiting for a final review of ${head:0:7} by $(printf '%s or ' "${review_models[@]}" | sed 's/ or $//'): fort-codex-local-review or fort-fable-local-review"

# 3. Round cap, counted from the first time the PR was ready so draft toggles don't reset it.
ready_at="$(pages "repos/$repo/issues/$pr/timeline?per_page=100" \
  | jq -r '[.[] | select(.event == "ready_for_review") | .created_at] | min // ""')"
[[ -n "$ready_at" ]] || ready_at="$(jq -r .created_at <<<"$pr_json")"
rounds="$(jq -r --arg t "$ready_at" \
  '[.[] | select(.verdict != "clean" and .at > $t)] | length' <<<"$code_reviews")"

case "$verdict" in
  waiting) set_status pending "$waiting"; exit 0 ;;
  findings)
    (( rounds < max_rounds )) || block failure "$rounds Codex rounds with findings: the owner decides"
    set_status failure "Codex findings open on ${head:0:7} (round $rounds of $max_rounds)"
    exit 0 ;;
esac

# 4. Card PRs carry their plans (gates 1 and 2), and the title and branch agree on the card.
# A split card may keep its parent's branch (title M12a1 on branch m12-a-...), but never the
# other way round or onto another card.
if [[ -n "$title_card" && -n "$branch_card" && "$title_card" != "$branch_card" \
      && ! "$title_card" =~ ^${branch_card}[0-9][a-z]?$ && ! "$title_card" =~ ^${branch_card}[a-z]$ ]]; then
  block failure "Title says $title_card but the branch says $branch_card"
fi
if [[ -n "$title_card" ]]; then
  for f in plan.md impl-plan.md; do
    api "repos/$repo/contents/docs/plans/$title_card/$f?ref=$head" >/dev/null 2>&1 \
      || block failure "Missing docs/plans/$title_card/$f (gates 1 and 2)"
  done
fi

# 5. Tier A waits for the owner's own comment that says only "Approved at <head SHA>". A PR is Tier A by its
# paths, by an edit to a Review tier line, by the card list, or when its card is A in the build plan on main.
tier_a=""
grep -qE "$tier_a_paths" <<<"$files" && tier_a="paths"
[[ "$tier_change" != "0" ]] && tier_a="${tier_a:+$tier_a, }a card's Review tier changes"
# A card's own tier comes from the build plan on main, never from the PR's copy (AGENTS.md "Review model"):
# fetched once and only when the PR names a card. plan_state is ok, or unreadable when the plan cannot be
# fetched or holds no card headings at all (a truncated file), and every named card is then Tier A.
plan="" plan_state=""
load_plan() {
  [[ -z "$plan_state" ]] || return 0
  if plan="$(gh api -H 'Accept: application/vnd.github.raw' "repos/$repo/contents/docs/build-plan.md?ref=main" 2>/dev/null)" \
     && grep -qE '^#### M[0-9]{2}' <<<"$plan"; then plan_state=ok; else plan_state=unreadable; fi
}
# Prints A, B, none (the card has no Review tier line) or missing (no section of its own, nor a parent's).
# A split card (M12a1) with no section of its own takes its parent's (M12a).
card_tier() { # id
  local id="$1" parent
  if ! grep -qE "^#### ${id}( |\$)" <<<"$plan"; then
    parent="$(sed -E 's/[0-9][a-z]?$//' <<<"$id")"
    if [[ "$parent" != "$id" ]] && grep -qE "^#### ${parent}( |\$)" <<<"$plan"; then card_tier "$parent"; return; fi
    echo missing; return 0
  fi
  awk -v id="$id" '$0 ~ "^#### " id "( |$)" {f=1; next} f && /^#{1,4} / {exit}
    f && /^- \*\*Review tier:\*\*/ {sub(/^- \*\*Review tier:\*\* */, ""); print substr($0, 1, 1); found=1; exit}
    END {if (!found) print "none"}' <<<"$plan"
}
add_tier_a() { tier_a="${tier_a:+$tier_a, }$1"; }

for c in $cards; do
  if grep -qE "$tier_a_cards" <<<"$c"; then add_tier_a "card $c"; fi   # the list stays: the plan only adds
  load_plan
  if [[ "$plan_state" != ok ]]; then
    add_tier_a "card $c: the build plan on main could not be read"
  elif tier="$(card_tier "$c")"; then
    case "$tier" in
      B | none) ;;                                         # the list alone decides
      A) add_tier_a "card $c (Review tier A)" ;;
      missing) add_tier_a "card $c is not in the build plan on main" ;;
      *) add_tier_a "card $c: its Review tier in the build plan on main is not A or B" ;;   # fail closed
    esac
  else
    add_tier_a "card $c: the build plan on main could not be parsed"   # the parser's own failure is Tier A
  fi
done
if [[ -n "$tier_a" ]]; then
  approved="$(jq -r --arg o "$owner_login" --arg h "$head" "
    [.[] | $owner_says | .body | capture(\"^\\\\s*Approved at (?<s>[0-9a-f]{7,40})\\\\s*$\")? | .s
     | select(. as \$s | \$h | startswith(\$s))] | length" <<<"$comments")"
  # GitHub's own review approval by the owner on the exact head counts too.
  ui_approved="$(jq -r --arg o "$owner_login" --arg h "$head" \
    '[.[] | select(.user.login == $o and .state == "APPROVED" and .commit_id == $h)] | length' <<<"$reviews")"
  if [[ "$approved" == "0" && "$ui_approved" == "0" ]]; then
    label add
    notify "Codex is happy. It's Tier A ($tier_a), so it needs your comment: Approved at $head" tier-a
    set_status pending "Codex clean. Tier A ($tier_a): waiting for owner's 'Approved at ${head:0:7}'"
    exit 0
  fi
fi

# A status belongs to a commit, so a head shared with another open PR could pass both.
shared="$(api "repos/$repo/commits/$head/pulls" | jq -r --argjson n "$pr" '[.[] | select(.state == "open" and .number != $n) | "#\(.number)"] | join(" ")')"
[[ -z "$shared" ]] || block failure "Head ${head:0:7} is shared with $shared; give each PR its own commit"

label remove
set_status success "Codex approved ${head:0:7}${tier_a:+; owner approved (Tier A)}"

# 6. Merge once the latest run of every required CI check is green on the same head.
runs="$(gh api --paginate "repos/$repo/commits/$head/check-runs?per_page=100" --jq '.check_runs[]' | jq -s '.')"
for name in "${required_checks[@]}"; do
  latest="$(jq -r --arg n "$name" \
    '[.[] | select(.name == $n and .app.slug == "github-actions")] | sort_by(.id) | last
     | if . == null then "" elif .status != "completed" then "running" else .conclusion end' <<<"$runs")"
  if [[ "$latest" != "success" ]]; then
    echo "#$pr: waiting for CI check '$name' (latest: ${latest:-none}) before merging"
    exit 0
  fi
done

# Nothing the decision used may have changed while we evaluated.
snapshot() { # pr-json comments-json reviews-json
  jq -r '[.head.sha, .title, (.draft|tostring), .base.ref] | join("|")' <<<"$1"
  jq -r '[.[] | .updated_at] | sort | join(",")' <<<"$2"
  jq -r 'length' <<<"$3"
}
before="$(snapshot "$pr_json" "$comments" "$reviews")"
after="$(snapshot "$(api "repos/$repo/pulls/$pr")" "$(pages "repos/$repo/issues/$pr/comments?per_page=100")" \
  "$(pages "repos/$repo/pulls/$pr/reviews?per_page=100")")"
if [[ "$before" != "$after" ]]; then
  echo "#$pr changed during evaluation; the next event re-evaluates it"
  exit 0
fi
echo "#$pr: all checks green, merging ${head:0:7}"
[[ "${DRY_RUN:-}" == "1" ]] && exit 0
gh pr merge "$pr" --repo "$repo" --squash --match-head-commit "$head"
