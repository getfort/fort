//! The relay attestation the gate signs (design/02 §7.1; ENF-005, ENF-024): an allow stamp on
//! every allowed call, and a deny stamp for a handshake denial. The codec, and its 2,048-byte
//! limit, are `fort_core::attest`'s.

use fort_core::attest::{AttestError, AttestKeys, ClaimVerdict, Claims, JsonRpcIds, sign};
use fort_core::gate::{Attestation, EgressRequest};
use fort_core::policy_ir::Sha256Digest;
use fort_core::{AgentId, DecisionId, Generation, ReasonCode, TimestampMs};
use sha2::{Digest, Sha256};

/// What every stamp of one decision is bound to: the current key, the stamping time, the
/// decision and the request as the relay will receive it.
pub(crate) struct Stamp<'a> {
    /// The relay attestation keys; only the current one signs.
    pub(crate) keys: &'a AttestKeys,
    /// The stamping time (`ts` is its whole seconds).
    pub(crate) now: TimestampMs,
    /// The decision (`did`, single-use at the relay).
    pub(crate) did: DecisionId,
    /// The request.
    pub(crate) r: &'a EgressRequest,
}

impl Stamp<'_> {
    /// `vd = allow` for `agent` at `generation` (ENF-005).
    pub(crate) fn allow(
        &self,
        agent: AgentId,
        generation: Generation,
    ) -> Result<Attestation, AttestError> {
        let claims = self.claims(ClaimVerdict::Allow, Some((agent, generation)));
        sign(&self.keys.current, &claims)
    }

    /// `vd = deny` with `rc` and the request `ids` (ENF-024). `who` is `None` when the gate does
    /// not vouch for the sandbox's identity (unknown, mismatched, or not looked up yet).
    pub(crate) fn deny(
        &self,
        who: Option<(AgentId, Generation)>,
        rc: ReasonCode,
        ids: JsonRpcIds,
    ) -> Result<Attestation, AttestError> {
        let mut claims = self.claims(ClaimVerdict::Deny, who);
        claims.rc = Some(rc);
        claims.ids = Some(ids);
        sign(&self.keys.current, &claims)
    }

    fn claims(&self, vd: ClaimVerdict, who: Option<(AgentId, Generation)>) -> Claims {
        let t = &self.r.target;
        Claims {
            v: 1,
            kid: self.keys.current.kid().to_owned(),
            ts: self.now.as_millis().div_euclid(1000),
            did: self.did,
            sid: self.r.sandbox_id.clone(),
            aid: who.map(|(a, _)| a),
            generation: who.map(|(_, g)| g),
            m: t.method.as_str().to_owned(),
            p: t.path.clone(),
            q: t.query.clone(),
            bh: body_hash(&self.r.body),
            vd,
            rc: None,
            ids: None,
            x: None,
        }
    }
}

/// `bh`: SHA-256 of the exact body bytes (the empty body included).
fn body_hash(body: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(body).into())
}
