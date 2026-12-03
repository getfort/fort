// State pills for projects, tool servers and providers. Labels are console text; an unknown
// value from the API is shown as text with a neutral pill.
import { useEffect, useState } from "react";

import type { Tone } from "../../design/index.js";
import { ProjectState } from "../../gen/fort/v1/project_service_pb.js";
import { ToolServerState } from "../../gen/fort/v1/tool_service_pb.js";

type Look = { readonly label: string; readonly tone: Tone; readonly dot: "filled" | "ring" };

export function projectLook(s: ProjectState): Look {
  switch (s) {
    case ProjectState.READY:
      return { label: "READY", tone: "allow", dot: "filled" };
    case ProjectState.PENDING:
      return { label: "PENDING", tone: "ask", dot: "ring" };
    case ProjectState.DELETING:
      return { label: "DELETING", tone: "neutral", dot: "ring" };
    case ProjectState.DELETED:
      return { label: "DELETED", tone: "neutral", dot: "filled" };
    case ProjectState.UNSPECIFIED:
      return { label: "UNKNOWN", tone: "neutral", dot: "ring" };
  }
}

export function serverLook(s: ToolServerState): Look {
  switch (s) {
    case ToolServerState.READY:
      return { label: "READY", tone: "allow", dot: "filled" };
    case ToolServerState.PENDING:
    case ToolServerState.STARTING:
      return { label: s === ToolServerState.PENDING ? "PENDING" : "STARTING", tone: "ask", dot: "ring" };
    case ToolServerState.FAILED:
      return { label: "FAILED", tone: "deny", dot: "filled" };
    case ToolServerState.STOPPING:
      return { label: "STOPPING", tone: "neutral", dot: "ring" };
    case ToolServerState.REMOVED:
      return { label: "REMOVED", tone: "neutral", dot: "filled" };
    case ToolServerState.UNSPECIFIED:
      return { label: "UNKNOWN", tone: "neutral", dot: "ring" };
  }
}

/** Provider `status` is a string (design/08): registering | ready | degraded | orphaned | deleting. */
export function providerLook(status: string): Look {
  switch (status) {
    case "ready":
      return { label: "READY", tone: "allow", dot: "filled" };
    case "registering":
      return { label: "REGISTERING", tone: "ask", dot: "ring" };
    case "degraded":
      return { label: "DEGRADED", tone: "deny", dot: "filled" };
    case "orphaned":
    case "deleting":
      return { label: status.toUpperCase(), tone: "neutral", dot: "ring" };
    default:
      return { label: status === "" ? "UNKNOWN" : status, tone: "neutral", dot: "ring" };
  }
}

/** "3 min ago", "5 h ago", "2 d ago". */
export function ago(ms: number, now: number): string {
  const min = Math.floor((now - ms) / 60_000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.floor(min / 60);
  return h < 48 ? `${h} h ago` : `${Math.floor(h / 24)} d ago`;
}

/** The current time, refreshed every `everyMs`, so relative times stay current. */
export function useNow(everyMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now());
    }, everyMs);
    return () => {
      clearInterval(t);
    };
  }, [everyMs]);
  return now;
}
