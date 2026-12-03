// The escape test from the console (design/16 §2.3, §3.2): `RunProbe`, one run at a time.
import { Code } from "@connectrpc/connect";
import { useCallback, useRef, useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { type RunProbeResponse, SystemService } from "../../gen/fort/v1/system_service_pb.js";

/** The CLI's deadline: above the 900 s `probe.run_timeout_secs` maximum (design/06 §2.6). */
const PROBE_DEADLINE_MS = 910_000;

const REASONS: Record<string, string> = {
  probe_running: "An escape test is already running. Wait for it to finish.",
  probe_cleanup_pending: "An earlier escape test is still being cleaned up. Try again after fortd finishes it (at the latest, the next restart).",
  stop_all_active: "All agents are stopped, which would block every attempt and prove nothing. Release the stop first.",
  runtime_not_governed: "The runtime is not governed by Fort, so the test can't run. Check System › Runtime.",
  probe_image_unavailable: "The probe image can't be pulled. Check the host's access to the registry.",
};

/** design/16 §2.3's refusals, in plain words. */
export function probeError(e: FortError): string {
  if (e.grpcCode === Code.DeadlineExceeded) return "The escape test ran out of time. It was cleaned up and recorded as inconclusive.";
  return REASONS[e.reason] ?? describe(e);
}

/** Runs the escape test and tracks it. */
export function useProbe() {
  const lifetime = useSessionLifetime();
  const system = useClient(SystemService);
  const [result, setResult] = useState<RunProbeResponse>();
  const [error, setError] = useState<FortError>();
  const [startedAt, setStartedAt] = useState<number>();
  const running = useRef(false);

  const run = useCallback(async () => {
    if (!lifetime.isCurrent() || running.current) return;
    running.current = true;
    setError(undefined);
    setResult(undefined);
    setStartedAt(Date.now());
    try {
      const result = await system.runProbe({ keepOnFailure: false }, { timeoutMs: PROBE_DEADLINE_MS });
      if (lifetime.isCurrent()) setResult(result);
    } catch (e) {
      if (lifetime.isCurrent()) setError(toFortError(e));
    } finally {
      if (lifetime.isCurrent()) { running.current = false; setStartedAt(undefined); }
    }
  }, [system, lifetime]);

  return { run, result, error, startedAt };
}
