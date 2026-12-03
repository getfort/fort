// Every API error becomes one typed value built from `fort.v1.ErrorDetail` (API-005). Text from
// the transport itself is never shown: without an ErrorDetail the message is a fixed sentence.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";

import {
  type Diagnostic,
  ErrorCode,
  ErrorDetailSchema,
  type FieldViolation,
  type MissingPermission,
} from "../gen/fort/v1/common_pb.js";

/** An API error as pages see it. */
export interface FortError {
  readonly code: ErrorCode;
  readonly grpcCode: Code;
  readonly message: string;
  readonly reason: string;
  readonly retryable: boolean;
  readonly retryAfterMs: number | undefined;
  readonly fieldViolations: readonly FieldViolation[];
  readonly missingPermissions: readonly MissingPermission[];
  readonly diagnostics: readonly Diagnostic[];
  readonly activeBundleHash: string | undefined;
  readonly requestId: string | undefined;
}

const FALLBACK: Partial<Record<Code, [ErrorCode, string]>> = {
  [Code.InvalidArgument]: [ErrorCode.INVALID_REQUEST, "Fort refused the request as invalid."],
  [Code.Unauthenticated]: [ErrorCode.UNAUTHENTICATED, "You are signed out."],
  [Code.PermissionDenied]: [ErrorCode.PERMISSION_DENIED, "You don't have permission to do this."],
  [Code.NotFound]: [ErrorCode.NOT_FOUND, "Not found."],
  [Code.AlreadyExists]: [ErrorCode.ALREADY_EXISTS, "It already exists."],
  [Code.ResourceExhausted]: [ErrorCode.RATE_LIMITED, "Fort is busy or the request is too large."],
  [Code.Unavailable]: [ErrorCode.RUNTIME_UNAVAILABLE, "Fort is unavailable. Try again."],
  [Code.DeadlineExceeded]: [ErrorCode.INTERNAL, "Fort took too long to answer."],
  [Code.Unimplemented]: [ErrorCode.INTERNAL, "This isn't available yet."],
};

/** Maps any thrown value to a [`FortError`]. */
export function toFortError(error: unknown): FortError {
  const ce = ConnectError.from(error);
  const detail = ce.findDetails(ErrorDetailSchema)[0];
  const [fallbackCode, fallbackText] = FALLBACK[ce.code] ?? [
    ErrorCode.INTERNAL,
    "Something went wrong in Fort.",
  ];
  const d = detail ?? create(ErrorDetailSchema, { code: fallbackCode });
  const retryAfter = d.retryAfter;
  return {
    code: d.code === ErrorCode.UNSPECIFIED ? fallbackCode : d.code,
    grpcCode: ce.code,
    message: d.message !== "" ? d.message : fallbackText,
    reason: d.reason,
    retryable: d.retryable,
    retryAfterMs: retryAfter
      ? Number(retryAfter.seconds) * 1000 + Math.floor(retryAfter.nanos / 1e6)
      : undefined,
    fieldViolations: d.fieldViolations,
    missingPermissions: d.missingPermissions,
    diagnostics: d.diagnostics,
    activeBundleHash: d.activeBundleHash !== "" ? d.activeBundleHash : undefined,
    requestId: d.requestId !== "" ? d.requestId : undefined,
  };
}

/** The sentence a page shows for an error. */
export function describe(error: FortError): string {
  return error.requestId ? `${error.message} (request ${error.requestId})` : error.message;
}
