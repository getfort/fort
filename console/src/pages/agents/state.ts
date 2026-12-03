// How each agent state looks: the mocks' pills (running green filled, updating ring, stopped
// square, crashed red).
import type { Tone } from "../../design/index.js";
import { AgentState } from "../../gen/fort/v1/agent_service_pb.js";

/** A state pill's tone, dot and label. */
export interface StatePill {
  readonly tone: Tone;
  readonly dot: "filled" | "ring" | "square";
  readonly label: string;
}

const PILLS: Record<AgentState, StatePill> = {
  [AgentState.UNSPECIFIED]: { tone: "neutral", dot: "ring", label: "UNKNOWN" },
  [AgentState.PENDING]: { tone: "neutral", dot: "ring", label: "PENDING" },
  [AgentState.CREATING]: { tone: "neutral", dot: "ring", label: "CREATING" },
  [AgentState.RUNNING]: { tone: "allow", dot: "filled", label: "RUNNING" },
  [AgentState.UPDATING]: { tone: "allow", dot: "ring", label: "UPDATING" },
  [AgentState.RESTARTING]: { tone: "ask", dot: "ring", label: "RESTARTING" },
  [AgentState.CRASHED]: { tone: "deny", dot: "filled", label: "CRASHED" },
  [AgentState.STOPPING]: { tone: "deny", dot: "ring", label: "STOPPING" },
  [AgentState.STOPPED]: { tone: "deny", dot: "square", label: "STOPPED" },
  [AgentState.DELETING]: { tone: "neutral", dot: "ring", label: "DELETING" },
  [AgentState.DELETED]: { tone: "neutral", dot: "square", label: "DELETED" },
  [AgentState.FAILED]: { tone: "deny", dot: "filled", label: "FAILED" },
  [AgentState.COMPLETED]: { tone: "neutral", dot: "filled", label: "COMPLETED" },
};

/** The pill for `state`. */
export function statePill(state: AgentState): StatePill {
  return PILLS[state];
}
