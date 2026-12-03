// Builds gRPC-web HTTP responses the way fortd's console listener sends them, for stub fetches.
import type { ConnectError } from "@connectrpc/connect";
import { setTrailerStatus, trailerSerialize } from "@connectrpc/connect/protocol-grpc-web";

function frame(flag: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = flag;
  new DataView(out.buffer).setUint32(1, payload.length);
  out.set(payload, 5);
  return out;
}

/** A 200 gRPC-web response with an optional message and a status trailer. */
export function grpcWebResponse(message: Uint8Array | null, error?: ConnectError, generation: string | null = "11".repeat(32)): Response {
  const parts = message ? [frame(0x00, message)] : [];
  parts.push(frame(0x80, trailerSerialize(setTrailerStatus(new Headers(), error))));
  const body = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    body.set(p, at);
    at += p.length;
  }
  return new Response(body, {
    status: 200,
    headers: { "content-type": "application/grpc-web+proto", ...(generation === null ? {} : { "x-fort-session-generation": generation }) },
  });
}

/** A plain HTTP answer from the console guard (design/17 §3.3 steps 1–5). */
export function guardResponse(status: number): Response {
  return new Response(JSON.stringify({ error: status === 401 ? "no_session" : "csrf" }), {
    status,
    headers: { "content-type": "application/json" },
  });
}
