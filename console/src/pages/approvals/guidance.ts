// What to tell the operator when a step-up fails: one sentence per design/03 `StepUpFailure`
// (the plan's decision; design/03 §3.6 gives the `stale_auth` advice).
const GUIDANCE: Readonly<Record<string, string>> = {
  stale_auth:
    "Your sign-in was older than Fort allows for this decision. Sign out of your company sign-in, then start again. Admins: set the step-up client to require a fresh sign-in every time.",
  access_denied: "The sign-in page reported that you declined. Nothing was decided.",
  expired: "The sign-in wasn't finished in time. Start again.",
  idp_unavailable: "Fort couldn't reach your company sign-in. Try again in a minute.",
  agent_stopped: "The agent was stopped, so Fort refused the request.",
  not_pending: "Someone else decided this request, or it expired, before your sign-in finished.",
  ineligible: "You can't decide this request: you lack permission, or you changed this agent's rules.",
  subject_mismatch: "You signed in as a different person than the one signed in to the console.",
  nonce_mismatch: "Fort couldn't verify the sign-in, so nothing was decided. Start again; tell your admin if it repeats.",
  nonce_missing: "Fort couldn't verify the sign-in, so nothing was decided. Start again; tell your admin if it repeats.",
  invalid_token: "Fort couldn't verify the sign-in, so nothing was decided. Start again; tell your admin if it repeats.",
  abandoned: "Fort restarted during the sign-in. The request is still pending; start again.",
};

/** The guidance for failure `code`; an unknown code is named in a fixed sentence. */
export function failureGuidance(code: string): string {
  return Object.hasOwn(GUIDANCE, code) ? (GUIDANCE[code] ?? "") : `The sign-in didn't complete (${code}). Start again.`;
}

/** Operator guidance for a refused `BeginDecision`, by its `ErrorDetail.reason`; undefined when
 *  there is none. The OIDC-only rule cannot be decided with a local password (design/18 §4). */
export function refusalGuidance(reason: string): string | undefined {
  return reason === "oidc_required"
    ? "This rule requires a sign-in through your identity provider, which a local account cannot give. Ask an administrator who signs in with single sign-on, or change the rule's step-up setting."
    : undefined;
}
