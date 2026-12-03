// Approvals (design/17 §2.4, §3.4): the live queue, one approval in full, and approve or deny
// through the device-code step-up (owner decision D2). The console begins a decision and watches
// it; only fortd completes it (CON-001).
import "./approvals.css";

import type { Client } from "@connectrpc/connect";
import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { type Approval, ApprovalService, ApprovalState } from "../../gen/fort/v1/approval_service_pb.js";
import { Detail } from "./Detail.js";
import { msOf, useNow } from "./format.js";
import { canDecide, useWhoAmI } from "./permissions.js";
import { useProjectNames } from "./projects.js";
import { Queue } from "./Queue.js";
import { type DecisionRequest, useStepUp } from "./stepup.js";
import { StepUpDialog } from "./StepUpDialog.js";
import { splitQueue, useApprovalWatch } from "./watch.js";

/** The Approvals page, at `/approvals` and `/approvals/:id`. */
export default function Page() {
  const client = useClient(ApprovalService);
  const [lifetime, setLifetime] = useState({ client, generation: 0 });
  // A client replacement remounts every page-local cache together. Session cookie replacement
  // under the same transport is a separate boundary (SPA-521), not inferred from display/CSRF.
  if (lifetime.client !== client) {
    setLifetime({ client, generation: lifetime.generation + 1 });
    return null;
  }
  return <ApprovalsPage key={lifetime.generation} client={client} />;
}

function ApprovalsPage({ client }: { readonly client: Client<typeof ApprovalService> }) {
  const { id: routeId } = useParams();
  const navigate = useNavigate();
  const watch = useApprovalWatch(client);
  const me = useWhoAmI();
  const stepUp = useStepUp();
  // The approval a step-up began on; its dialog stays until closed, whatever the queue does.
  const [deciding, setDeciding] = useState<Approval | undefined>(undefined);
  const now = useNow(5_000);
  const projectName = useProjectNames();
  const { pending, decided } = splitQueue(watch.approvals);
  // At /approvals, the newest request is pinned the first time there is one, then put in the URL,
  // so the request on screen never changes under the reader when another arrives or this one is
  // decided elsewhere. The pin is held in state from that first render, so no arrival can race it.
  const [pinned, setPinned] = useState<string | undefined>(undefined);
  const newest = pending[0]?.id;
  if (routeId === undefined && pinned === undefined && newest !== undefined) setPinned(newest);
  if (routeId !== undefined && pinned !== undefined) setPinned(undefined);
  const id = routeId ?? pinned;
  useEffect(() => {
    if (routeId === undefined && pinned !== undefined) void navigate(`/approvals/${pinned}`, { replace: true });
  }, [routeId, pinned, navigate]);
  const live = id !== undefined ? watch.approvals.get(id) : undefined;
  // Refetch the server's rendering whenever the watch reports a change to this approval.
  // A recorded approve below quorum changes neither the state nor the decided time, only the decisions.
  const key = `${id ?? ""}:${String(live?.state ?? "")}:${String(msOf(live?.decidedTime) ?? "")}:${String(live?.decisions.length ?? 0)}:${String(live?.approvalsCounted ?? 0)}`;
  const detail = useRpc(key, (signal) =>
    id === undefined ? Promise.resolve(undefined) : client.getApproval({ approvalId: id }, { signal }).then((r) => r.approval),
  );
  // A previous selection's answer is never shown for this one (useRpc keeps it while loading),
  // and while a decided request is being re-read, the watch's decided copy wins over a stale
  // pending one, so Approve isn't offered for a request that is already decided.
  const fetched = detail.data?.id === id && id !== undefined ? detail.data : undefined;
  const staleWhileDecided = live !== undefined && live.state !== ApprovalState.PENDING && fetched?.state === ApprovalState.PENDING;
  const approval = staleWhileDecided ? live : (fetched ?? live);
  const decide = (req: DecisionRequest) => {
    if (approval?.id !== req.approvalId) return;
    setDeciding(approval);
    stepUp.start(req);
  };

  return (
    <div className="fort-page fort-apr-page">
      <header className="fort-apr-page__head">
        <h1>Approvals</h1>
        <p className="fort-apr-muted">Warden asks a person before these calls run. Requests expire if nobody decides.</p>
      </header>
      <div className="fort-apr-columns">
        <Queue
          pending={pending}
          decided={decided}
          selected={id}
          synced={watch.synced}
          fresh={watch.fresh}
          error={watch.error}
          reconnecting={watch.reconnecting}
          now={now}
          projectName={projectName}
          onSelect={(next) => {
            void navigate(`/approvals/${next}`);
          }}
        />
        <Detail
          approval={approval}
          error={id !== undefined ? detail.error : undefined}
          canDecide={approval !== undefined && canDecide(me, approval.projectId)}
          me={me?.principal?.id}
          busy={stepUp.phase.kind !== "idle"}
          now={now}
          projectName={projectName}
          onDecide={decide}
        />
      </div>
      {deciding !== undefined && (
        <StepUpDialog
          approval={deciding}
          phase={stepUp.phase}
          cancelError={stepUp.cancelError}
          onCancel={stepUp.cancel}
          onReopen={stepUp.reopen}
          onClose={() => {
            stepUp.reset();
            setDeciding(undefined);
          }}
        />
      )}
    </div>
  );
}
