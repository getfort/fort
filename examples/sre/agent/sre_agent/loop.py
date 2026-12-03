"""The sweep and the LLM <-> tools loop (design/14 §3.1, §3.3)."""

import json
import re
import time

import anthropic

from .config import Config
from .fort_errors import Outcome, TransientError
from .log import log
from .mcp_http import FrozenCall, McpHttp
from .prompts import SYSTEM_PROMPT, incident_prompt

FAIL_BACKOFF_SECONDS = 60  # after an arc_fail_* answer (design/14 §3.2)
MAX_RESULT_CHARS = 50_000
MAX_SCHEMA_CHARS = 16_384
TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")


class Agent:
    def __init__(self, cfg: Config, mcp: McpHttp, llm: anthropic.Anthropic, sleep=time.sleep, clock=time.monotonic):
        self.cfg, self.mcp, self.llm = cfg, mcp, llm
        self.sleep, self.clock = sleep, clock
        self.tools: list[dict] | None = None

    def sweep(self) -> None:
        """Check every namespace once; investigate each Degraded or Failed deployment."""
        self.mcp.initialize()
        if not self.tools:
            self.tools = [c for t in self.mcp.tools_list() if (c := to_claude_tool(t))]
        for ns in self.cfg.namespaces:
            for dep in self._list_deployments(ns):
                if dep.get("status") in ("Degraded", "Failed"):
                    self.investigate(ns, dep)

    def _list_deployments(self, ns: str) -> list[dict]:
        out = self.mcp.call(FrozenCall("list_deployments", {"namespace": ns}))
        data = structured(out.result) if out.kind == "result" and not out.result.get("isError") else None
        deps = data.get("deployments") if isinstance(data, dict) else None
        if not isinstance(deps, list):
            log("warning", "list_deployments failed", namespace=ns, outcome=out.kind)
            return []
        return [d for d in deps if isinstance(d, dict)]

    def investigate(self, ns: str, dep: dict) -> None:
        """One append-only conversation per incident."""
        name = str(dep.get("name"))[:63]
        log("info", "incident opened", namespace=ns, deployment=name)
        messages: list[dict] = [{"role": "user", "content": incident_prompt(ns, dep)}]
        for _ in range(self.cfg.max_turns):
            try:
                resp = self.llm.messages.create(
                    model=self.cfg.model,
                    max_tokens=16000,
                    system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
                    thinking={"type": "adaptive"},
                    output_config={"effort": self.cfg.effort},
                    tools=self.tools,
                    tool_choice={"type": "auto"},
                    messages=messages,
                )
            except anthropic.APIError as e:
                log("warning", "llm request failed; incident abandoned", error=type(e).__name__)
                return
            if resp.stop_reason in ("refusal", "max_tokens"):
                log("warning", "incident abandoned", stop_reason=resp.stop_reason)
                return
            messages.append({"role": "assistant", "content": resp.content})  # never rewritten
            calls = [b for b in resp.content if b.type == "tool_use"]
            if not calls:
                summary = "".join(b.text for b in resp.content if b.type == "text")
                log("info", "incident closed", namespace=ns, deployment=name, summary=summary[:1000])
                return
            # Sequential: an approval wait blocks the rest. All results go back in one message.
            messages.append({"role": "user", "content": [self.run_tool(c) for c in calls]})
        log("warning", "max turns reached", namespace=ns, deployment=name)

    def run_tool(self, call) -> dict:
        try:
            frozen = FrozenCall(call.name, call.input)  # arguments frozen here (SRE-006)
        except ValueError:
            return tool_result(call.id, Outcome("error", message="Tool arguments are not valid JSON."))
        out = self.mcp.call(frozen)
        if out.kind == "ask":
            out = self._wait_for_approval(frozen, out.approval_id)
        log("info", "tool call finished", tool=call.name, outcome=out.kind)
        if out.kind == "fail":
            self.sleep(FAIL_BACKOFF_SECONDS)
        return tool_result(call.id, out)

    def _wait_for_approval(self, frozen: FrozenCall, approval_id: str) -> Outcome:
        """Retry the identical call until the approval is decided (design/03 §3.17)."""
        log("info", "approval pending", approval=approval_id, tool=frozen.name)
        deadline = self.clock() + self.cfg.approval_max_wait
        pause, unanswered = self.cfg.approval_poll, False
        while self.clock() < deadline:
            self.sleep(pause)
            pause = self.cfg.approval_poll
            try:
                out = self.mcp.call(frozen)
            except TransientError as e:  # the retry may or may not have reached the tool server
                log("warning", "approval retry failed", approval=approval_id, kind=e.kind)
                pause, unanswered = 60, True
                continue
            if out.kind == "fail":  # Fort could not decide; the approval may still be pending
                log("warning", "approval retry failed", approval=approval_id, kind="fail")
                pause = FAIL_BACKOFF_SECONDS
                continue
            if out.kind == "ask" and out.approval_id == approval_id:
                continue  # still pending; ENF-008 reuses it
            if out.kind == "ask":  # a new approval. Do not keep re-asking.
                log("info", "approval ended", approval=approval_id, new_approval=out.approval_id)
                if unanswered:  # an earlier retry may have run after the approval and lost its answer
                    return Outcome("error", message=f"Fort Warden: the outcome after approval {approval_id} "
                                   "is unknown (a retry got no answer). Check the current state before acting.")
                # A new id does not say why: expiry, a spent grant or another lifecycle change (design/03 §3.17).
                return Outcome("error", message=f"Fort Warden: retry returned a different approval ID (previous: "
                               f"{approval_id}). Check the current state before acting.")
            return out
        log("warning", "approval not granted in time", approval=approval_id)
        return Outcome(
            "error",
            message=f"Fort Warden: approval {approval_id} not granted within {self.cfg.approval_max_wait}s.",
        )


def to_claude_tool(tool: object) -> dict | None:
    """A Claude tool definition, or None for an entry the agent will not offer the model."""
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not TOOL_NAME.match(tool["name"]):
        return None
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict) or len(json.dumps(schema)) > MAX_SCHEMA_CHARS:
        schema = {"type": "object"}
    return {"name": tool["name"], "description": str(tool.get("description", ""))[:1024], "input_schema": schema}


def structured(result: dict) -> object:
    """The tool's structured output, or its first text block parsed as JSON."""
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    content = result.get("content")
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                return json.loads(item.get("text", ""))
            except (ValueError, TypeError):
                return None
    return None


def tool_result(tool_use_id: str, out: Outcome) -> dict:
    if out.kind != "result":
        return {"type": "tool_result", "tool_use_id": tool_use_id, "content": out.message, "is_error": True}
    content = out.result.get("content")
    items = content if isinstance(content, list) else []
    texts = [i.get("text", "") for i in items if isinstance(i, dict) and i.get("type") == "text"]
    text = "\n".join(t for t in texts if isinstance(t, str))
    if not text and "structuredContent" in out.result:
        text = json.dumps(out.result["structuredContent"])
    return {
        "type": "tool_result",
        "tool_use_id": tool_use_id,
        "content": text[:MAX_RESULT_CHARS] or "(no output)",
        "is_error": bool(out.result.get("isError")),
    }
