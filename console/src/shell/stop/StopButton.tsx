import { useState } from "react";
import { type UIMatch, useMatches } from "react-router";

import { Button, Icon } from "../../design/index.js";
import { type AgentRoute, StopDialog } from "./StopDialog.js";

/** The agent of the current page, if it is an agent page. The top bar renders in the parent
 *  `Layout`, beside the `Outlet`, where `useParams` can't see the child route; `useMatches`
 *  returns every matched route, so the last one with both params is the agent page. */
function currentAgentRoute(matches: readonly UIMatch[]): AgentRoute | undefined {
  for (let i = matches.length - 1; i >= 0; i -= 1) {
    const { project, agent } = matches[i]?.params ?? {};
    if (project !== undefined && agent !== undefined) return { project, agent };
  }
  return undefined;
}

/** The red "Stop…" button on every page. It stays above any open dialog and keeps working
 *  (design/17 §3.5); `data-fort-stop` lets dialogs keep it in their Tab order. On an agent page
 *  the dialog also offers "Stop only <project>/<agent>". */
export function StopButton() {
  const [open, setOpen] = useState(false);
  // Each click brings the stop controls to the front, closing any dialog the stop dialog opened
  // above them (design/17 §3.5).
  const [front, setFront] = useState(0);
  const route = currentAgentRoute(useMatches());
  return (
    <span className="fort-stop" data-fort-stop-wrap="">
      <Button variant="danger" icon={<Icon name="stop" />} data-fort-stop="" onClick={() => { setOpen(true); setFront((n) => n + 1); }}>
        Stop…
      </Button>
      <StopDialog open={open} front={front} mode="all" agentRoute={route} onClose={() => { setOpen(false); }} />
    </span>
  );
}
