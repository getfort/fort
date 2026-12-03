//! The relay attestation codec shared by the gate (signer) and the relay (verifier), design/02 §7
//! (authoritative, R3). Pure: `hmac` + `sha2`, no I/O.
//!
//! Header: `v1.<b64url(JCS(claims))>.<b64url(HMAC-SHA256(k, "fort/attest/v1." ‖ claims_b64))>`,
//! base64url without padding. The interop vectors in `xtask/vectors/attest/` are run by these tests
//! and by the gate's and the relay's.

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::gate::Attestation;
use crate::ids::{AgentId, DecisionId, Generation, SandboxId, hex_lower};
use crate::policy_ir::Sha256Digest;
use crate::reason::{ReasonClass, ReasonCode};
use crate::time::TimestampMs;

/// The longest header the relay accepts (design/02 §7.1); `sign` refuses to make a longer one.
const MAX_HEADER_LEN: usize = 2048;

/// Domain separator of the MAC.
const MAC_DOMAIN: &[u8] = b"fort/attest/v1.";

/// Domain separator of the key id.
const KID_DOMAIN: &[u8] = b"fort/attest-kid/v1";

/// The attestation HMAC key: 32 random bytes from `/var/lib/fort/keys/attest.key`. Not
/// `Clone` (share it behind an `Arc`). The secret lives on the heap, so moving the key leaves no
/// copy behind, and it is zeroed on drop; so is the hasher that derives the key id.
pub struct AttestKey {
    kid: String,
    secret: Box<[u8; 32]>,
}

impl AttestKey {
    /// Takes over a secret (the caller's buffer is zeroed when `secret` drops) and derives its
    /// key id: the first 16 hex characters of `SHA-256("fort/attest-kid/v1" ‖ secret)`.
    pub fn new(secret: Zeroizing<[u8; 32]>) -> Self {
        let mut boxed = Box::new([0u8; 32]);
        boxed.copy_from_slice(secret.as_slice());
        // The caller's buffer is zeroed here, not whenever it would otherwise go out of scope.
        drop(secret);
        let digest: [u8; 32] = Sha256::new()
            .chain_update(KID_DOMAIN)
            .chain_update(boxed.as_slice())
            .finalize()
            .into();
        let mut kid = hex_lower(&digest);
        kid.truncate(16);
        Self { kid, secret: boxed }
    }

    /// The key id carried in the `kid` claim.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The secret, for the codec only.
    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

impl Drop for AttestKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Never prints the secret (SEC-002).
impl fmt::Debug for AttestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestKey")
            .field("kid", &self.kid)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// The current key and, during a rotation window, the previous one.
#[derive(Debug)]
pub struct AttestKeys {
    /// Signs new attestations.
    pub current: AttestKey,
    /// Still verifies during rotation.
    pub previous: Option<AttestKey>,
}

impl AttestKeys {
    /// The key with id `kid`, current first.
    pub fn by_kid(&self, kid: &str) -> Option<&AttestKey> {
        std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|k| k.kid == kid)
    }
}

/// The verdict claim. `Allow` lets the relay forward the request. `Deny` is a handshake deny
/// stamp (ENF-024, design/02 §8.4 item 6): the relay answers it and never forwards it. `Ask` is
/// reserved; `sign` and `verify` refuse it (`VerdictNotAllow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimVerdict {
    /// `"allow"`.
    Allow,
    /// `"ask"` (reserved).
    Ask,
    /// `"deny"`: a handshake deny stamp.
    Deny,
}

/// One JSON-RPC request id: an integer or a string.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    /// A number id.
    Int(i64),
    /// A string id.
    Str(String),
}

/// The `ids` claim of a deny stamp (design/02 §7.1): the id of a single request, the ids of a
/// batch's requests in body order, or `null` when every item is a notification. `"ids": null` is
/// `Some(JsonRpcIds::Null)` in [`Claims::ids`], distinct from an absent claim.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcIds {
    /// A single request.
    One(RpcId),
    /// A batch's requests, at least one.
    Batch(Vec<RpcId>),
    /// Notifications only.
    Null,
}

/// A present `ids` claim, `null` included, is `Some`.
fn present_ids<'de, D: Deserializer<'de>>(d: D) -> Result<Option<JsonRpcIds>, D::Error> {
    JsonRpcIds::deserialize(d).map(Some)
}

/// The attestation claims (design/02 §7.1), serialised with JCS. `Debug` shows the query's and
/// extension's sizes only (SEC-002).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// Format version, `1`.
    pub v: u8,
    /// Key id ([`AttestKey::kid`]).
    pub kid: String,
    /// Unix seconds at stamping.
    pub ts: i64,
    /// The decision.
    pub did: DecisionId,
    /// The sandbox.
    pub sid: SandboxId,
    /// The agent; absent only in a deny stamp for a sandbox the gate does not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aid: Option<AgentId>,
    /// Its generation (claim `gen`; `gen` is a reserved word in Rust 2024); present exactly when
    /// `aid` is.
    #[serde(rename = "gen", default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Generation>,
    /// HTTP method, uppercase.
    pub m: String,
    /// Target path.
    pub p: String,
    /// Target query (`""` in v0).
    pub q: String,
    /// SHA-256 of the exact request body.
    pub bh: Sha256Digest,
    /// The verdict.
    pub vd: ClaimVerdict,
    /// The deny stamp's reason code; present exactly when `vd` is `deny`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rc: Option<ReasonCode>,
    /// The deny stamp's request ids; present exactly when `vd` is `deny`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_ids"
    )]
    pub ids: Option<JsonRpcIds>,
    /// Extension claims; absent in v0 and never in a deny stamp (design/13 defines `{"a2a": …}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<serde_json::Map<String, serde_json::Value>>,
}

impl fmt::Debug for Claims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Claims")
            .field("v", &self.v)
            .field("kid", &self.kid)
            .field("ts", &self.ts)
            .field("did", &self.did)
            .field("sid", &self.sid)
            .field("aid", &self.aid)
            .field("gen", &self.generation)
            .field("m", &self.m)
            .field("p", &self.p)
            .field("q_len", &self.q.len())
            .field("bh", &self.bh)
            .field("vd", &self.vd)
            .field("rc", &self.rc)
            .field("ids", &self.ids)
            .field("x_keys", &self.x.as_ref().map(serde_json::Map::len))
            .finish()
    }
}

impl Claims {
    /// The claims-shape rules of design/02 §7.1 (`Malformed`): `v` is 1; an allow carries `aid`
    /// and `gen` and no `rc` or `ids`; a deny stamp carries a non-`arc_ask_*` `rc`, `ids` (a
    /// batch of at least one id) and no `x`, with `aid` and `gen` both present or both absent.
    /// `ask` passes here: step 7 refuses it (`VerdictNotAllow`), after the MAC check.
    pub(crate) fn check_shape(&self) -> Result<(), AttestError> {
        let ok = self.v == 1
            && match self.vd {
                ClaimVerdict::Allow => {
                    self.rc.is_none()
                        && self.ids.is_none()
                        && self.aid.is_some()
                        && self.generation.is_some()
                }
                ClaimVerdict::Deny => {
                    self.rc
                        .as_ref()
                        .is_some_and(|rc| rc.class() != ReasonClass::Ask)
                        && self
                            .ids
                            .as_ref()
                            .is_some_and(|ids| !matches!(ids, JsonRpcIds::Batch(b) if b.is_empty()))
                        && self.x.is_none()
                        && self.aid.is_some() == self.generation.is_some()
                }
                ClaimVerdict::Ask => true,
            };
        if ok {
            Ok(())
        } else {
            Err(AttestError::Malformed)
        }
    }
}

/// What a valid attestation allows. The relay must `match` it: a deny stamp is answered and never
/// forwarded (design/10 §3.7 step 7a), so no allow-shaped value exists for one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verified {
    /// `vd = allow`: forward after the relay's replay and sandbox checks.
    Allow(AllowClaims),
    /// `vd = deny`: answer with a JSON-RPC error per id, or `202` for `ids = null` (ENF-024).
    HandshakeDenial(DenyStamp),
}

impl Verified {
    /// The decision id, the replay cache's key (design/10 §3.7 step 7).
    pub fn did(&self) -> &DecisionId {
        match self {
            Self::Allow(a) => &a.did,
            Self::HandshakeDenial(d) => &d.did,
        }
    }

    /// The stamping time in unix seconds, which sets the replay entry's expiry.
    pub fn ts(&self) -> i64 {
        match self {
            Self::Allow(a) => a.ts,
            Self::HandshakeDenial(d) => d.ts,
        }
    }

    /// Builds the value for claims that passed steps 1–6: `ask` is `VerdictNotAllow`, a shape
    /// error `Malformed`.
    fn from_claims(c: &Claims) -> Result<Self, AttestError> {
        c.check_shape()?;
        match (c.vd, c.aid, c.generation, &c.rc, &c.ids) {
            (ClaimVerdict::Allow, Some(aid), Some(generation), None, None) => {
                Ok(Self::Allow(AllowClaims {
                    did: c.did,
                    ts: c.ts,
                    sid: c.sid.clone(),
                    aid,
                    generation,
                    x: c.x.clone(),
                }))
            }
            (ClaimVerdict::Deny, _, _, Some(rc), Some(ids)) => {
                Ok(Self::HandshakeDenial(DenyStamp {
                    did: c.did,
                    ts: c.ts,
                    sid: c.sid.clone(),
                    rc: rc.clone(),
                    ids: ids.clone(),
                }))
            }
            (ClaimVerdict::Ask, ..) => Err(AttestError::VerdictNotAllow),
            _ => Err(AttestError::Malformed),
        }
    }
}

/// The claims of a verified allow. `Debug` shows the extension's size only (SEC-002).
#[derive(Clone, PartialEq, Eq)]
pub struct AllowClaims {
    /// The decision.
    pub did: DecisionId,
    /// Unix seconds at stamping.
    pub ts: i64,
    /// The sandbox, which the relay maps to `(aid, generation)` (design/10 §3.7 step 8).
    pub sid: SandboxId,
    /// The agent.
    pub aid: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// Extension claims; absent in v0.
    pub x: Option<serde_json::Map<String, serde_json::Value>>,
}

impl fmt::Debug for AllowClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllowClaims")
            .field("did", &self.did)
            .field("ts", &self.ts)
            .field("sid", &self.sid)
            .field("aid", &self.aid)
            .field("gen", &self.generation)
            .field("x_keys", &self.x.as_ref().map(serde_json::Map::len))
            .finish()
    }
}

/// A verified handshake deny stamp (ENF-024): what the relay answers with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyStamp {
    /// The decision.
    pub did: DecisionId,
    /// Unix seconds at stamping.
    pub ts: i64,
    /// The sandbox (possibly one the gate does not know).
    pub sid: SandboxId,
    /// The reason code the agent sees (`data.reason_code`).
    pub rc: ReasonCode,
    /// The request ids to answer, in body order.
    pub ids: JsonRpcIds,
}

/// The request as the relay received it, which the claims must match (design/02 §7.2 step 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestView<'a> {
    /// HTTP method, uppercase.
    pub method: &'a str,
    /// Path.
    pub path: &'a str,
    /// Query, without `?`.
    pub query: &'a str,
    /// SHA-256 of the received body.
    pub body_sha256: Sha256Digest,
}

/// The accepted clock skew around `ts` (`[attest]`, R49): 30 s past, 5 s future by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Freshness {
    /// How old `ts` may be.
    pub max_past: Duration,
    /// How far in the future `ts` may be.
    pub max_future: Duration,
}

impl Freshness {
    /// True when `now − max_past ≤ ts ≤ now + max_future`, with `now` in whole seconds
    /// (`now.as_millis().div_euclid(1000)`), so the window edges are exact. Computed in `i128`,
    /// so no input overflows.
    pub fn accepts(&self, ts: i64, now: TimestampMs) -> bool {
        let now = i128::from(now.as_millis().div_euclid(1000));
        let past = i128::from(self.max_past.as_secs());
        let future = i128::from(self.max_future.as_secs());
        (now - past..=now + future).contains(&i128::from(ts))
    }
}

impl Default for Freshness {
    fn default() -> Self {
        Self {
            max_past: Duration::from_secs(30),
            max_future: Duration::from_secs(5),
        }
    }
}

/// Why an attestation could not be produced or was rejected (design/02 §7.2, §7.3).
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestError {
    /// Not one header, too long, not three parts, wrong version or not decodable.
    #[error("malformed attestation")]
    Malformed,
    /// The claims are not their own JCS encoding.
    #[error("attestation claims not canonical")]
    NonCanonical,
    /// No key with the claimed id.
    #[error("unknown attestation key")]
    UnknownKey,
    /// The MAC does not verify.
    #[error("bad attestation mac")]
    BadMac,
    /// `ts` outside the freshness window.
    #[error("stale attestation")]
    Stale,
    /// Method, path, query, body or sandbox differ from the request.
    #[error("attestation does not match the request")]
    Mismatch,
    /// The decision id was already used (raised by the relay's replay cache, not by `verify`;
    /// TLH-006).
    #[error("attestation replayed")]
    Replay,
    /// The relay's replay cache is full; the request is refused (fail closed).
    #[error("attestation replay cache full")]
    Busy,
    /// The claims carry the reserved verdict `ask`: `sign` refuses it and `verify` rejects it
    /// (design/02 §7.2 step 7, ENF-005).
    #[error("attestation verdict is not allow")]
    VerdictNotAllow,
    /// No longer returned: the M01c stub's error, kept so the frozen enum is unchanged.
    #[error("attestation codec not implemented")]
    NotImplemented,
}

/// Signs `claims` with `key`: `v1.<b64url(JCS(claims))>.<b64url(HMAC-SHA256(key,
/// "fort/attest/v1." ‖ claims_b64))>`. Signs allows and well-formed deny stamps; `ask` is
/// `VerdictNotAllow` and a claims-shape error `Malformed` (ENF-005, ENF-024). Claims whose `kid`
/// is not `key`'s, or a header over 2,048 bytes, are `Malformed` too: no relay would accept them.
/// Claims whose JCS bytes would not parse back to the same claims are `Malformed` too: RFC 8785
/// writes every number as a double, so an integer beyond ±2^53 may be rounded and an integral
/// float such as `1.0` or `-0.0` would read back as an integer. So whatever `sign` returns passes
/// `verify`'s step 2 unchanged.
pub fn sign(key: &AttestKey, claims: &Claims) -> Result<Attestation, AttestError> {
    claims.check_shape()?;
    if claims.vd == ClaimVerdict::Ask {
        return Err(AttestError::VerdictNotAllow);
    }
    if claims.kid != key.kid() {
        return Err(AttestError::Malformed);
    }
    let jcs = serde_jcs::to_vec(claims).map_err(|_| AttestError::Malformed)?;
    // RFC 8785 writes every number as a double: refuse claims it would change.
    if serde_json::from_slice::<Claims>(&jcs).ok().as_ref() != Some(claims) {
        return Err(AttestError::Malformed);
    }
    let claims_b64 = URL_SAFE_NO_PAD.encode(jcs);
    let tag = mac(key, &claims_b64)?.finalize().into_bytes();
    let header_value = format!("v1.{claims_b64}.{}", URL_SAFE_NO_PAD.encode(tag));
    if header_value.len() > MAX_HEADER_LEN {
        return Err(AttestError::Malformed);
    }
    Ok(Attestation { header_value })
}

/// `HMAC-SHA256(key, "fort/attest/v1." ‖ claims_b64)`, before finalising.
fn mac(key: &AttestKey, claims_b64: &str) -> Result<Hmac<Sha256>, AttestError> {
    // HMAC takes any key length, so this never fails; if it did, nothing is signed or accepted.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key.secret())
        .map_err(|_| AttestError::Malformed)?;
    m.update(MAC_DOMAIN);
    m.update(claims_b64.as_bytes());
    Ok(m)
}

/// Verifies one `x-fort-attest` header against `keys`, the received request and `now`
/// (design/02 §7.2 steps 1–7; the replay cache and the sandbox map are the relay's). An `Ok` is
/// either [`Verified::Allow`] or a well-formed [`Verified::HandshakeDenial`], which the relay
/// answers and never forwards; `ask` is `VerdictNotAllow`. `now` is compared with `ts` in whole
/// seconds, `now.as_millis().div_euclid(1000)`, so the window edges (−30 s, +5 s) are exact.
pub fn verify(
    keys: &AttestKeys,
    header: &str,
    req: &RequestView<'_>,
    now: TimestampMs,
    window: Freshness,
) -> Result<Verified, AttestError> {
    let (claims_b64, tag) = split(header)?;
    let claims = decode(claims_b64)?;
    let key = keys.by_kid(&claims.kid).ok_or(AttestError::UnknownKey)?;
    // Constant-time comparison.
    mac(key, claims_b64)?
        .verify_slice(&tag)
        .map_err(|_| AttestError::BadMac)?;
    check_claims(&claims, req, now, window)
}

/// Step 1: at most 2,048 bytes, exactly `v1`, claims and MAC (so two headers joined with a comma
/// are three-plus parts), the MAC decodable. Returns the claims part and the MAC bytes.
fn split(header: &str) -> Result<(&str, Vec<u8>), AttestError> {
    if header.len() > MAX_HEADER_LEN {
        return Err(AttestError::Malformed);
    }
    let mut parts = header.split('.');
    let (Some("v1"), Some(claims_b64), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AttestError::Malformed);
    };
    let tag = URL_SAFE_NO_PAD
        .decode(tag)
        .map_err(|_| AttestError::Malformed)?;
    Ok((claims_b64, tag))
}

/// Step 2: decode, parse (unknown and duplicate fields are errors), the claims-shape rules
/// (`Malformed`, before any key is used), then byte equality with the JCS re-encoding
/// (`NonCanonical`), so one set of claims has one header.
fn decode(claims_b64: &str) -> Result<Claims, AttestError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| AttestError::Malformed)?;
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| AttestError::Malformed)?;
    claims.check_shape()?;
    if serde_jcs::to_vec(&claims).map_err(|_| AttestError::Malformed)? != bytes {
        return Err(AttestError::NonCanonical);
    }
    Ok(claims)
}

/// design/02 §7.2 steps 5–7 on claims that steps 1–4 decoded and authenticated: fresh within
/// `window` (`Stale`), bound to this request (`Mismatch`), and an allow or a well-formed deny
/// stamp (`ask` is `VerdictNotAllow`, a shape error `Malformed`).
pub(crate) fn check_claims(
    claims: &Claims,
    req: &RequestView<'_>,
    now: TimestampMs,
    window: Freshness,
) -> Result<Verified, AttestError> {
    if !window.accepts(claims.ts, now) {
        return Err(AttestError::Stale);
    }
    if claims.m != req.method
        || claims.p != req.path
        || claims.q != req.query
        || claims.bh != req.body_sha256
    {
        return Err(AttestError::Mismatch);
    }
    Verified::from_claims(claims)
}

#[cfg(test)]
#[path = "attest_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "attest_vector_tests.rs"]
mod vector_tests;
