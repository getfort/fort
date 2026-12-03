#!/usr/bin/env bash
# Tests for codex-gate.sh's review, Tier A, and required-CI safeguards (SPA-475, SPA-503).
# The gate runs against a stub `gh` that answers from fixtures, with DRY_RUN=1, so nothing
# touches GitHub. Each case prints one line; the script exits non-zero if any case fails.
#
# Usage: codex-gate-test.sh      (GATE=<path> tests another copy of the gate, for mutation checks)
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gate="${GATE:-$here/codex-gate.sh}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/badawk"
head_sha="1111111111111111111111111111111111111111"

# The stub `gh`: only `gh api <endpoint> [flags]` for the calls the gate makes, answered from $T/*.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
unexpected() { echo "stub gh: unexpected: $*" | tee -a "$T/unexpected.log" >&2; exit 9; }
[[ "$1" == api ]] || unexpected "$*"
shift
ep="" jq_expr=""
while (($#)); do
  case "$1" in
    --jq) jq_expr="$2"; shift 2 ;;
    -H) shift 2 ;;
    -X) [[ "$2" == GET ]] || unexpected "$*"; shift 2 ;;
    -f | -F) unexpected "$*" ;;
    -*) shift ;;
    *) ep="$1"; shift ;;
  esac
done
out() { if [[ -n "$jq_expr" ]]; then jq -r "$jq_expr"; else cat; fi; }
case "$ep" in
  repos/o/r/pulls/7/reviews* | repos/o/r/issues/7/timeline* | repos/o/r/commits/*/pulls*) echo '[]' ;;
  repos/o/r/pulls/7/files*) out <"$T/files.json" ;;
  repos/o/r/pulls/7) out <"$T/pr.json" ;;
  repos/o/r/issues/7/comments*) out <"$T/comments.json" ;;
  repos/o/r/commits/*/check-runs*)
    [[ "$ep" == "repos/o/r/commits/$(jq -r .head.sha "$T/pr.json")/check-runs?per_page=100" ]] \
      || unexpected "$ep"
    out <"$T/check-runs.json" ;;
  repos/o/r/contents/docs/plans/*) [[ ! -e "$T/noplans" ]] && echo '{}' ;;
  repos/o/r/contents/docs/build-plan.md\?ref=*)
    ref="${ep##*ref=}"
    echo "ref=$ref" >>"$T/refs.log"
    if [[ "$ref" == main ]]; then cat "$T/plan.main"; else cat "$T/plan.other"; fi ;;
  *) unexpected "$ep" ;;
esac
STUB
chmod +x "$tmp/bin/gh"
cat >"$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo 'unexpected notification transport' >>"$T/unexpected.log"
exit 9
STUB
chmod +x "$tmp/bin/curl"
printf '#!/bin/sh\nexit 2\n' >"$tmp/badawk/awk" # a parser that fails
chmod +x "$tmp/badawk/awk"

failed=0
case_failed=0
fail() { echo "FAIL $case_name: $1"; echo "    ${output//$'\n'/$'\n'    }"; failed=1; case_failed=1; }

# plan <file> <tier-line...>: a build plan with M99a (the given lines under its heading) and M99b (tier B).
plan() {
  local f="$1"; shift
  { echo '# Build plan'; echo '#### M99b — another card'; echo '- **Review tier:** B'; echo
    echo '#### M99a — the card under test'; printf '%s\n' "$@"; echo '- **Size:** S'; } >"$f"
}

# Independent fixture defaults must never follow the production gate's model pin.
review_fixture() {
  jq -n --arg h "${REVIEW_SHA:-$head_sha}" --arg m "${REVIEW_MODEL:-gpt-6-astra}" \
    --arg r "${REVIEW_LOGIN:-fort-reviewer[bot]}" --arg v "${REVIEW_VERDICT:-clean}" \
    --argjson b "${REVIEW_BLOCKING:-0}" --arg brief "${BRIEF_FIXTURE:-}" --arg ask "${ASK_FIXTURE:-}" --arg owner "${OWNER_FIXTURE:-none}" --arg head "$head_sha" \
    --arg base "${REVIEW_BASE:-}" --argjson extra "${EXTRA_REVIEWS:-[]}" '
    (if $base == "none" then [] else
      [{user: {login: $r}, created_at: "2026-11-02T00:00:00Z", updated_at: "2026-11-02T00:00:00Z",
        performed_via_github_app: null,
        body: ("<!-- fort-codex-review:v1 " +
          ({sha: $h, gate: "code", model: $m, verdict: $v, blocking: $b} | tojson) + " -->")}] end)
    + (if $owner == "none" then [] else
      [{user: {login: "thenashef"}, created_at: "2026-11-03T00:00:00Z", updated_at: "2026-11-03T00:00:00Z",
        performed_via_github_app: (if $owner == "app" then {slug: "claude"} else null end),
        body: ((if $owner == "session" then "[session test] " else "" end) + "Approved at " +
          (if $owner == "stale" then "2222222222222222222222222222222222222222" else $head end))}]
      end)
    + (if $brief == "" then [] else [{body: "[session writer]\n\n# What PR #7 actually contains",
         html_url: "https://example.test/brief/7"}] end)
    + (if $ask == "" then [] else [{body: "[session writer] OWNER DECISION NEEDED: choose an option",
         updated_at: "2026-11-04T00:00:00Z", created_at: "2026-11-04T00:00:00Z"}] end)
    # EXTRA_REVIEWS: more reviewer comments, [{model, verdict?, blocking?, sha?, minute?, login?}], where
    # `model` is raw JSON (a test may pass an array) and `minute` orders them (zero-padded).
    + [$extra[] | ("2026-11-02T00:" + ((.minute // 0) | tostring | ("0" + .)[-2:]) + ":00Z") as $at
       | {user: {login: (.login // "fort-reviewer[bot]")}, created_at: $at, updated_at: $at,
          performed_via_github_app: null,
          body: ("<!-- fort-codex-review:v1 " + ({sha: (.sha // $head), gate: "code", model: .model,
            verdict: (.verdict // "clean"), blocking: (.blocking // 0)} | tojson) + " -->")}]' >"$tmp/comments.json"
}

check_fixture() {
  jq -n --arg ci "${CI_FIXTURE:-empty}" --arg name "${CI_CHECK:-rust (x86_64)}" '
    ["rust (x86_64)", "cargo deny", "check"] | to_entries
    | map({id: (.key + 101), name: .value, app: {slug: "github-actions"},
           status: "completed", conclusion: "success"})
    | if $ci == "empty" then []
      elif $ci == "green" then .
      elif $ci == "missing" then map(select(.name != $name))
      elif $ci == "failed" or $ci == "running" then
        . + [ .[] | select(.name == $name) | .id -= 100 ]
        | map(if .name == $name and .id >= 101 then
            if $ci == "failed" then .conclusion = "failure"
            else .status = "in_progress" | .conclusion = null end
          else . end)
      else error("unknown CI fixture") end
    | {check_runs: .}' >"$tmp/check-runs.json"
}

# run <title> <branch> <card-for-plan-files> [base-ref]: fresh fixtures, $output, and $gate_rc.
run() {
  local title="$1" branch="$2" card="$3" base="${4:-main}"
  export T="$tmp"
  jq -n --arg t "$title" --arg b "$branch" --arg base "$base" --arg h "$head_sha" --arg needs "${NEEDS_OWNER_FIXTURE:-}" \
    '{user: {login: "thenashef"}, state: "open", draft: false, head: {sha: $h, ref: $b}, base: {ref: $base}, title: $t,
      html_url: "https://example.test/pr/7", labels: (if $needs == "" then [] else [{name:"needs-owner"}] end), created_at: "2026-11-01T00:00:00Z"}' >"$tmp/pr.json"
  if [[ -n "$card" ]]; then
    jq -n --arg f "docs/plans/$card/plan.md" '[{filename: $f}, {filename: "docs/notes.md"}]' >"$tmp/files.json"
  else echo '[{"filename": "docs/notes.md"}]' >"$tmp/files.json"; fi
  if [[ -n "${EXTRA_FILE:-}" ]]; then # one more changed file, for the Tier A path cases
    jq --arg f "$EXTRA_FILE" '. + [{filename: $f}]' "$tmp/files.json" >"$tmp/files.extra" && mv "$tmp/files.extra" "$tmp/files.json"
  fi
  : >"$tmp/refs.log"
  : >"$tmp/unexpected.log"
  case_failed=0
  if ! review_fixture || ! check_fixture; then
    output="fixture generation failed"; gate_rc=1; return
  fi
  output="$(PATH="${GATE_PATH_PREFIX:+$GATE_PATH_PREFIX:}$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r DRY_RUN=1 \
    GH_TOKEN=x SLACK_WEBHOOK_URL="${NOTICE_FIXTURE:+https://invalid.example/not-used}" bash "$gate" 7 2>&1)"
  gate_rc=$?
}

# The waiting text names both pinned final-review models and both helpers.
waiting_text="Waiting for a final review of ${head_sha:0:7} by gpt-6-astra or claude-fable-5-2: fort-codex-local-review or fort-fable-local-review"

# expect <name> <success|pending|pending_review|failure|owner_cap> [reason substring] [merge]
expect() {
  case_name="$1"
  local state="" merge="${4:-absent}"
  [[ "$gate_rc" == 0 ]] || fail "gate crashed (exit $gate_rc)"
  [[ ! -s "$tmp/unexpected.log" ]] || fail "unexpected gh invocation: $(cat "$tmp/unexpected.log")"
  case "$2" in
    success)
      state=success
      grep -q -- '-> success: Codex approved' <<<"$output" || fail "wanted success" ;;
    pending)
      state=pending
      grep -q -- '-> pending: Codex clean. Tier A (' <<<"$output" || fail "wanted pending, Tier A" ;;
    pending_review)
      state=pending
      grep -qFx -- "#7 ${head_sha:0:7} -> pending: $waiting_text" <<<"$output" \
        || fail "wanted pending review of current head by a pinned final-review model"
      local desc
      desc="$(grep -- '-> pending: ' <<<"$output" | sed 's/^.*-> pending: //')"
      ((${#desc} <= 140)) || fail "the status description is ${#desc} characters; GitHub keeps 140"
      grep -q -- 'Codex clean\|Codex approved' <<<"$output" && fail "must not accept review" ;;
    failure)
      state=failure
      grep -q -- '-> failure: Codex findings open' <<<"$output" || fail "wanted blocking findings" ;;
    owner_cap)
      state=failure
      grep -qE -- '-> failure: [0-9]+ Codex rounds with findings: the owner decides' <<<"$output" \
        || fail "wanted the round cap to hand the PR to the owner" ;;
    *) fail "unknown outcome '$2'" ;;
  esac
  if [[ -n "${3:-}" ]]; then
    grep -qF -- "$3" <<<"$output" || fail "reason lacks '$3'"
  fi
  [[ "$(grep -c -- '-> ' <<<"$output")" == 1 ]] || fail "wanted exactly one gate status"
  grep -- '-> ' <<<"$output" | grep -qvF -- "-> $state:" && fail "contradictory gate status"
  case "$merge" in
    absent) grep -qF 'all checks green, merging' <<<"$output" && fail "must not merge" ;;
    merge)
      grep -qFx "#7: all checks green, merging ${head_sha:0:7}" <<<"$output" || fail "wanted current-head dry-run merge"
      grep -qF 'waiting for CI' <<<"$output" && fail "must not wait for CI when merging" ;;
    *) fail "unknown merge expectation '$merge'" ;;
  esac
  grep -vq '^ref=main$' "$tmp/refs.log" && fail "the plan was read from a ref other than main"
  ((case_failed == 0)) && echo "ok   $1"
  return 0
}
no_plan_reads() { [[ ! -s "$tmp/refs.log" ]] || fail "the plan was fetched but must not be"; }

plan "$tmp/plan.other" '- **Review tier:** B'

case_name=card_tier_a_in_plan_is_tier_a
plan "$tmp/plan.main" '- **Review tier:** A (a reason)'
run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'card M99a (Review tier A)'

case_name=card_tier_b_in_plan_passes
plan "$tmp/plan.main" '- **Review tier:** B'
run 'M99a: x' m99-a-x M99a
expect "$case_name" success

case_name=plan_unreadable_is_tier_a
rm -f "$tmp/plan.main" # the fetch fails
run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'could not be read'

case_name=headingless_plan_requires_owner
echo 'A truncated file with no card headings' >"$tmp/plan.main"
run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'could not be read'

case_name=card_missing_from_plan_is_tier_a
plan "$tmp/plan.main" '- **Review tier:** B'
run 'M98a: x' m98-a-x M98a
expect "$case_name" pending 'M98a is not in the build plan'

case_name=card_without_tier_line_follows_the_list
plan "$tmp/plan.main" # M99a has no Review tier line
run 'M99a: x' m99-a-x M99a
expect "$case_name" success
printf '%s\n' '# Build plan' '#### M05b — a listed card' '- **Size:** M' >"$tmp/plan.main"
run 'M05b: x' m05-b-x M05b
expect "$case_name" pending 'card M05b'

case_name=list_card_with_plan_b_is_still_tier_a
printf '%s\n' '# Build plan' '#### M05b — a listed card' '- **Review tier:** B' >"$tmp/plan.main"
run 'M05b: x' m05-b-x M05b
expect "$case_name" pending 'card M05b'

case_name=split_card_inherits_its_parents_tier
printf '%s\n' '# Build plan' '#### M99a — the parent' '- **Review tier:** A' >"$tmp/plan.main"
run 'M99a1: x' m99-a1-x M99a1
expect "$case_name" pending 'card M99a1 (Review tier A)'
printf '%s\n' '# Build plan' '#### M99a — the parent' '- **Review tier:** B' >"$tmp/plan.main"
run 'M99a1: x' m99-a1-x M99a1
expect "$case_name" success

case_name=parser_failure_is_tier_a
plan "$tmp/plan.main" '- **Review tier:** A'
GATE_PATH_PREFIX="$tmp/badawk" run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'could not be parsed'

case_name=unknown_tier_value_is_tier_a
plan "$tmp/plan.main" '- **Review tier:** C'
run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'is not A or B'
plan "$tmp/plan.main" '- **Review tier:**'
run 'M99a: x' m99-a-x M99a
expect "$case_name" pending 'is not A or B'

case_name=plan_is_read_from_main_not_the_base_branch
plan "$tmp/plan.main" '- **Review tier:** B'
plan "$tmp/plan.other" '- **Review tier:** A'
run 'M99a: x' m99-a-x M99a release
[[ "$(cat "$tmp/refs.log")" == ref=main ]] || fail "refs.log should be exactly one read of main"
expect "$case_name" success

case_name=plan_is_read_from_main_not_the_head
plan "$tmp/plan.main" '- **Review tier:** B'
plan "$tmp/plan.other" '- **Review tier:** A'
run 'M99a: x' m99-a-x M99a
[[ "$(cat "$tmp/refs.log")" == ref=main ]] || fail "refs.log should be exactly one read of main"
expect "$case_name" success

case_name=fu_pr_without_a_card_is_unchanged
rm -f "$tmp/plan.main" # a fetch would fail, and must not happen
run 'FU (SPA-9): x' fu-spa-9-x ''
no_plan_reads
expect "$case_name" success

# The release signing key's file is Tier A by path (SPA-667); its neighbours are not.
EXTRA_FILE=crates/fort-config/src/manifest.rs run 'FU (SPA-9): x' fu-spa-9-x ''
expect signing_key_file_is_tier_a pending 'paths'
EXTRA_FILE=crates/fort-config/src/manifest_tests.rs run 'FU (SPA-9): x' fu-spa-9-x ''
expect signing_key_tests_file_is_not_tier_a success
for near in crates/fort-config/src/manifest.rs.bak crates/fort-config/src/manifestXrs; do
  EXTRA_FILE="$near" run 'FU (SPA-9): x' fu-spa-9-x ''
  expect "signing_key_lookalike_is_not_tier_a ($near)" success
done

case_name=astra_current_head_accepted_sol_rejected
plan "$tmp/plan.main" '- **Review tier:** A'
run 'M99a: x' m99-a-x M99a
expect "$case_name (Astra)" pending 'card M99a (Review tier A)'
for model in gpt-6.1-sol gpt-6-sol; do
  REVIEW_MODEL="$model" run 'M99a: x' m99-a-x M99a
  expect "astra_current_head_accepted_sol_rejected ($model)" pending_review
done

case_name=astra_wrong_bot_or_stale_head_rejected
plan "$tmp/plan.main" '- **Review tier:** A'
REVIEW_LOGIN='fort-builder[bot]' run 'M99a: x' m99-a-x M99a
expect "$case_name (wrong bot)" pending_review
REVIEW_SHA=2222222222222222222222222222222222222222 run 'M99a: x' m99-a-x M99a
expect "astra_wrong_bot_or_stale_head_rejected (stale head)" pending_review

case_name=astra_findings_block
plan "$tmp/plan.main" '- **Review tier:** A'
REVIEW_VERDICT=findings run 'M99a: x' m99-a-x M99a
expect "$case_name (verdict findings, zero blocking)" failure
REVIEW_BLOCKING=1 run 'M99a: x' m99-a-x M99a
expect "astra_findings_block (clean verdict, one blocking)" failure

case_name=astra_tier_a_needs_owner
plan "$tmp/plan.main" '- **Review tier:** A'
for owner in none session app stale; do
  OWNER_FIXTURE="$owner" CI_FIXTURE=green run 'M99a: x' m99-a-x M99a
  expect "astra_tier_a_needs_owner ($owner)" pending 'card M99a (Review tier A)'
done
OWNER_FIXTURE=human CI_FIXTURE=green run 'M99a: x' m99-a-x M99a
expect 'astra_tier_a_needs_owner (human)' success 'owner approved (Tier A)' merge

case_name=astra_required_ci_blocks_merge
plan "$tmp/plan.main" '- **Review tier:** A'
OWNER_FIXTURE=human run 'M99a: x' m99-a-x M99a
expect "$case_name (empty)" success "waiting for CI check 'rust (x86_64)' (latest: none)"
for check in 'rust (x86_64)' 'cargo deny' check; do
  for ci in missing failed running; do
    case "$ci" in missing) latest=none ;; failed) latest=failure ;; running) latest=running ;; esac
    OWNER_FIXTURE=human CI_FIXTURE="$ci" CI_CHECK="$check" run 'M99a: x' m99-a-x M99a
    expect "astra_required_ci_blocks_merge ($check, $ci)" success "waiting for CI check '$check' (latest: $latest)"
  done
done
OWNER_FIXTURE=human CI_FIXTURE=green run 'M99a: x' m99-a-x M99a
expect 'astra_required_ci_blocks_merge (green)' success 'owner approved (Tier A)' merge

# Presentation only: inspect full dry-run JSON; never execute rendered commands.
notice() { sed -n 's/^  slack-payload: //p' <<<"$output" | jq -er '.text'; }
command_block() { awk '/^```$/{inside=!inside; next} inside' <<<"$1"; }
# Final reviews by either pinned model (SPA-539): Astra or Fable, exact match, each model's latest
# review at the head clean, the round cap counting both.
fu() { run 'FU (SPA-9): x' fu-spa-9-x ''; }
f='claude-fable-5-2'
a='gpt-6-astra'
other_sha=2222222222222222222222222222222222222222

case_name=fable_clean_merges
REVIEW_MODEL="$f" CI_FIXTURE=green fu
expect "$case_name (FU)" success 'Codex approved' merge
plan "$tmp/plan.main" '- **Review tier:** A'
REVIEW_MODEL="$f" OWNER_FIXTURE=human CI_FIXTURE=green run 'M99a: x' m99-a-x M99a
expect "fable_clean_merges (Tier A, owner approved)" success 'owner approved (Tier A)' merge
REVIEW_MODEL="$f" run 'M99a: x' m99-a-x M99a
expect "fable_clean_merges (Tier A, no approval)" pending 'card M99a (Review tier A)'

case_name=astra_clean_merges
CI_FIXTURE=green fu
expect "$case_name" success 'Codex approved' merge

case_name=unlisted_model_ignored
for model in claude-opus-5-5 claude-fable-5-1 gpt-6.1-sol gpt-6-sol; do
  REVIEW_MODEL="$model" fu
  expect "unlisted_model_ignored ($model)" pending_review
done

case_name=model_match_is_exact
for model in GPT-6-ASTRA 'gpt-6-astra ' Claude-Fable-5-2; do
  REVIEW_BASE=none EXTRA_REVIEWS="$(jq -cn --arg m "$model" '[{model: $m}]')" fu
  expect "model_match_is_exact ('$model')" pending_review
done
REVIEW_BASE=none EXTRA_REVIEWS='[{"model": ["claude-fable-5-2"]}]' fu
expect "model_match_is_exact (array)" pending_review

case_name=fable_wrong_bot_or_stale_head_rejected
REVIEW_MODEL="$f" REVIEW_LOGIN='fort-builder[bot]' fu
expect "$case_name (wrong bot)" pending_review
REVIEW_MODEL="$f" REVIEW_SHA="$other_sha" fu
expect "fable_wrong_bot_or_stale_head_rejected (stale head)" pending_review

case_name=fable_findings_block
REVIEW_MODEL="$f" REVIEW_VERDICT=findings fu
expect "$case_name (verdict findings, zero blocking)" failure
REVIEW_MODEL="$f" REVIEW_BLOCKING=1 fu
expect "fable_findings_block (clean verdict, one blocking)" failure

case_name=fable_findings_not_cleared_by_astra_clean
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" --arg a "$a" \
  '[{model: $f, verdict: "findings", blocking: 1, minute: 0}, {model: $a, minute: 5}]')" fu
expect "$case_name" failure

case_name=astra_findings_not_cleared_by_fable_clean
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" --arg a "$a" \
  '[{model: $a, verdict: "findings", blocking: 1, minute: 0}, {model: $f, minute: 5}]')" fu
expect "$case_name" failure

case_name=fable_findings_then_fable_clean_merges
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" \
  '[{model: $f, verdict: "findings", blocking: 1, minute: 0}, {model: $f, minute: 5}]')" fu
expect "$case_name" success 'Codex approved' merge

case_name=unlisted_clean_does_not_clear_findings
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" \
  '[{model: $f, verdict: "findings", blocking: 1, minute: 0}, {model: "claude-opus-5-5", minute: 5}]')" fu
expect "$case_name" failure

case_name=same_second_findings_and_clean_is_findings
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" \
  '[{model: $f, verdict: "findings", blocking: 1, minute: 5}, {model: $f, minute: 5}]')" fu
expect "$case_name (findings listed first)" failure
REVIEW_BASE=none CI_FIXTURE=green EXTRA_REVIEWS="$(jq -cn --arg f "$f" \
  '[{model: $f, minute: 5}, {model: $f, verdict: "findings", blocking: 1, minute: 5}]')" fu
expect "same_second_findings_and_clean_is_findings (clean listed first)" failure

case_name=round_cap_counts_both_models
rounds_json() { # count [extra-sol-findings]: findings reviews alternating Astra and Fable, one a minute
  jq -cn --argjson n "$1" --argjson s "${2:-0}" --arg f "$f" --arg a "$a" '
    [range(0; $n) | {model: (if . % 2 == 0 then $a else $f end), verdict: "findings", blocking: 1, minute: .}]
    + [range($n; $n + $s) | {model: "gpt-6.1-sol", verdict: "findings", blocking: 1, minute: .}]'
}
REVIEW_BASE=none EXTRA_REVIEWS="$(rounds_json 11)" fu
expect "$case_name (11, both models)" failure 'round 11 of 12'
REVIEW_BASE=none EXTRA_REVIEWS="$(rounds_json 12)" fu
expect "round_cap_counts_both_models (12, both models)" owner_cap '12 Codex rounds with findings'
REVIEW_BASE=none EXTRA_REVIEWS="$(rounds_json 11 4)" fu
expect "round_cap_counts_both_models (11 plus 4 unlisted)" failure 'round 11 of 12'

case_name=notice_exact_owner_comment
plan "$tmp/plan.main" '- **Review tier:** A'
NOTICE_FIXTURE=1 BRIEF_FIXTURE=1 CI_FIXTURE=green run 'M99a: self-authored' m99-a-x M99a
expect "$case_name" pending
text="$(notice)" || fail 'missing full notice payload'
grep -qxF "Approved at $head_sha" <<<"$text" || fail 'missing full approval text'
grep -qF 'https://example.test/brief/7' <<<"$text" || fail 'missing owner brief link'
grep -qF 'https://example.test/pr/7' <<<"$text" || fail 'missing PR link'
command="$(command_block "$text")"
sh -n -c "$command" || fail 'rendered command syntax'
# shellcheck disable=SC2016 # Assert the literal displayed command; never execute it.
[[ "$(grep -cF '"$fort_gh" pr comment' <<<"$command")" == 1 ]] || fail 'expected one comment action'
for part in 'unset GH_TOKEN GITHUB_TOKEN' 'fort_login=' 'fort_head=' 'exit 1' 'identity lookup failed' 'head lookup failed' 'personal GitHub login' 'PR head changed' "$head_sha"; do
  grep -qF "$part" <<<"$command" || fail "command lacks $part"
done
# shellcheck disable=SC2016 # Literal rendered variable names.
guard_line="$(grep -nF 'if [ "$fort_head"' <<<"$command" | cut -d: -f1)"
# shellcheck disable=SC2016 # Literal rendered variable names.
post_line="$(grep -nF '"$fort_gh" pr comment' <<<"$command" | cut -d: -f1)"
[[ -n "$guard_line" && -n "$post_line" && "$guard_line" -lt "$post_line" ]] || fail 'head guard must precede comment'
grep -qF 'GH_TOKEN=x' <<<"$text" && fail 'token value leaked'
grep -qF 'pr review' <<<"$text" && fail 'must not recommend review approval'
[[ "$command" == *'--body '\''Approved at '"$head_sha"* ]] || fail 'body is not captured full head'

case_name=notice_changed_head_and_hostile_title
saved_head="$head_sha"
head_sha=2222222222222222222222222222222222222222
NOTICE_FIXTURE=1 CI_FIXTURE=green run $'M99a: quote\' "$()" ```\n<@U>&' m99-a-x M99a
expect "$case_name" pending
text="$(notice)" || fail 'missing changed-head payload'
command="$(command_block "$text")"
sh -n -c "$command" || fail 'hostile-title command syntax'
grep -qF "$head_sha" <<<"$command" || fail 'missing new captured head'
grep -qF "$saved_head" <<<"$command" && fail 'stale body/head'
grep -qF 'quote' <<<"$command" && fail 'title became command input'
grep -qF '<@U>' <<<"$text" && fail 'title kept active Slack mention'
grep -qF 'Owner brief not found' <<<"$text" || fail 'missing honest brief fallback'
head_sha="$saved_head"

case_name=notice_generic_owner_action
NOTICE_FIXTURE=1 BRIEF_FIXTURE=1 ASK_FIXTURE=1 run 'M99a: question' m99-a-x M99a
text="$(notice)" || fail 'missing generic payload'
grep -qF 'Decision:' <<<"$text" || fail 'missing actual required action'
grep -qF 'https://example.test/brief/7' <<<"$text" || fail 'missing generic context'
grep -qF 'pr comment' <<<"$text" && fail 'generic blocker got approval command'
[[ ! -s "$tmp/unexpected.log" ]] || fail 'unexpected transport'

case_name=notice_suppression
NOTICE_FIXTURE=1 NEEDS_OWNER_FIXTURE=1 CI_FIXTURE=green run 'M99a: already notified' m99-a-x M99a
expect "$case_name" pending
grep -qF 'slack-payload:' <<<"$output" && fail 'repeated notice'
CI_FIXTURE=green run 'M99a: webhook absent' m99-a-x M99a
grep -qF 'slack-payload:' <<<"$output" && fail 'notice without webhook'
NOTICE_FIXTURE=1 OWNER_FIXTURE=human CI_FIXTURE=green run 'M99a: approved' m99-a-x M99a
expect "$case_name (approved)" success 'owner approved (Tier A)' merge
grep -qF 'slack-payload:' <<<"$output" && fail 'approval still notified'

case_name=notice_invalid_command_context
head_sha=short
NOTICE_FIXTURE=1 CI_FIXTURE=green run 'M99a: malformed context' m99-a-x M99a
expect "$case_name" pending
text="$(notice)" || fail 'missing refused-context payload'
grep -qF 'Command unavailable' <<<"$text" || fail 'missing explicit refusal'
grep -qF 'pr comment' <<<"$text" && fail 'malformed context got command'
head_sha="$saved_head"

((failed == 0)) && echo "codex-gate-test: all cases passed"
exit "$failed"
