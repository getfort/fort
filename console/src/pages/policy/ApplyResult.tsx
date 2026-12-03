import { describe, type FortError } from "../../api/errors.js";
import { Notice } from "../../design/index.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";
import type { ApplyBundleResponse } from "../../gen/fort/v1/policy_service_pb.js";
import { shortHash } from "./Summary.js";

/** The diagnostic the server gives a bundle it can't re-pack byte for byte (design/01 §2.3). */
export const NOT_CANONICAL = "POL-E0306";

/** design/17 §4: `bundle_not_canonical`, and the CLI fallback. */
export function NotCanonical({ source }: { readonly source: "folder" | "tar" }) {
  return (
    <div className="policy-error" role="alert">
      <p>
        {source === "folder" ? "This folder could not be packed like fort packs it." : "This file is not a bundle as fort writes it."} Apply it from the
        command line instead:
      </p>
      <pre className="policy-cli">fort apply &lt;dir&gt;</pre>
    </div>
  );
}

/** design/17 §4: `STEP_UP_REQUIRED`. A widening apply needs a sign-in step-up, which the console does not run in v0. */
function StepUpRequired() {
  return (
    <div className="policy-error" role="alert">
      <p>This apply widens what agents may do and needs a sign-in step-up. Run:</p>
      <pre className="policy-cli">fort apply &lt;dir&gt;</pre>
    </div>
  );
}

/** The sentence and details for an error from validate, diff or apply (design/17 §4). */
export function PolicyError({ error, source }: { readonly error: FortError; readonly source: "folder" | "tar" }) {
  if (error.code === ErrorCode.BUNDLE_CONFLICT) {
    return <Notice tone="warn">Someone applied a different bundle meanwhile. The changes below are now against the new active bundle; review them and apply again.</Notice>;
  }
  // A caller who can sign in is told to run `fort apply`; another reason (a diff too large to confirm) is the server's own message.
  if (error.code === ErrorCode.STEP_UP_REQUIRED && error.reason === "") return <StepUpRequired />;
  if (error.reason === "bundle_not_canonical" || error.diagnostics.some((d) => d.code === NOT_CANONICAL)) return <NotCanonical source={source} />;
  if (error.code === ErrorCode.PERMISSION_DENIED && error.missingPermissions.length > 0) {
    // RBAC-005: Apply is authorised per diff; the server says which permissions are missing.
    return (
      <div className="policy-error" role="alert">
        <p>{describe(error)} This change needs:</p>
        <ul className="policy-missing">
          {error.missingPermissions.map((m) => (
            <li key={`${m.permission}@${m.scope}:${m.object}`}>
              <span className="fort-mono fort-mono--chip">{m.permission}</span> at <span className="fort-mono">{m.scope}</span>
              {m.object !== "" && <span className="policy-muted"> ({m.object})</span>}
            </li>
          ))}
        </ul>
      </div>
    );
  }
  return <Notice tone="error">{describe(error)}</Notice>;
}

/** The outcome of a successful apply. */
export function Applied({ result }: { readonly result: ApplyBundleResponse }) {
  if (result.noop) return <Notice tone="info">No change: this bundle is identical to the active one.</Notice>;
  return (
    <Notice tone="info">
      Applied bundle {shortHash(result.bundleHash)}
      {result.applyId !== "" && ` · ${result.applyId}`}. Agents update in the background; follow them on Overview.
    </Notice>
  );
}
