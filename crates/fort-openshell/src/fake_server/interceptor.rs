//! The fake gateway's interceptor client (design/07; openshell-extension-points §6): `Evaluate`
//! with `VALIDATE` before an interceptable write and `POST_COMMIT` after it. The proposed
//! operation and committed response are `ProtoJSON` from the vendored descriptor set:
//! lowerCamelCase, defaults omitted, `(openshell.options.v1.secret)` fields removed. Calls carry
//! the extension JWT when configured (L-F1). A validate interceptor that denies blocks the
//! write; one that is unreachable or slower than 500 ms fails it closed (L-F7). Post-commit is
//! awaited by the caller and fail-open (L-F3).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use tokio::net::{TcpListener, UnixStream};
use tokio_util::sync::CancellationToken;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Status};

use super::tls::Caller;
use super::{FakeServerError, json};
use crate::pb::openshell::gateway_interceptor::v1 as gi;
use gi::gateway_interceptor_client::GatewayInterceptorClient;

/// How long the gateway waits for an interceptor.
const TIMEOUT: Duration = Duration::from_millis(500);

/// Where an interceptor listens.
#[derive(Clone, Debug)]
pub enum InterceptorEndpoint {
    /// A Unix socket, as the gateway uses.
    Unix(PathBuf),
    /// An `http://` endpoint.
    Http(String),
}

/// The gateway identity the extension JWT is minted with (design/07 §3.3).
#[derive(Clone, Debug)]
pub struct FakeJwt {
    /// `iss = openshell-gateway:<gateway_id>`.
    pub gateway_id: String,
    /// The header `kid`.
    pub kid: String,
}

/// The interceptor registrations: `(name, endpoint)` for each phase, and the JWT.
#[derive(Clone, Debug, Default)]
pub struct InterceptorTarget {
    /// The fail-closed validate registration (`fort`).
    pub validate: Option<(String, InterceptorEndpoint)>,
    /// The fail-open post-commit registration (`fort-audit`).
    pub post_commit: Option<(String, InterceptorEndpoint)>,
    /// Attach an extension JWT to every call.
    pub jwt: Option<FakeJwt>,
}

struct Registration {
    name: String,
    channel: Channel,
}

struct Signer {
    key: EncodingKey,
    public_pem: String,
    jwt: FakeJwt,
}

/// The connected interceptors.
pub(crate) struct Interceptor {
    validate: Option<Registration>,
    post_commit: Option<Registration>,
    signer: Option<Signer>,
}

fn err(e: impl std::fmt::Display) -> FakeServerError {
    FakeServerError::Interceptor(e.to_string())
}

/// A loopback TCP port whose connections are piped to the Unix socket `path`, so tonic's
/// built-in transport can reach it; the listener and every piped connection end with `cancel`
/// (the fake's shutdown).
pub(crate) async fn forward(
    path: PathBuf,
    cancel: CancellationToken,
) -> Result<SocketAddr, FakeServerError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(err)?;
    let addr = listener.local_addr().map_err(err)?;
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = cancel.cancelled() => break,
                a = listener.accept() => a,
            };
            let Ok((mut tcp, _)) = accepted else { break };
            let (path, cancel) = (path.clone(), cancel.clone());
            tokio::spawn(async move {
                if let Ok(mut unix) = UnixStream::connect(&path).await {
                    tokio::select! {
                        () = cancel.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix) => {}
                    }
                }
            });
        }
    });
    Ok(addr)
}

async fn connect(
    endpoint: &InterceptorEndpoint,
    cancel: &CancellationToken,
) -> Result<Channel, FakeServerError> {
    let uri = match endpoint {
        InterceptorEndpoint::Http(uri) => uri.clone(),
        InterceptorEndpoint::Unix(path) => {
            format!("http://{}", forward(path.clone(), cancel.clone()).await?)
        }
    };
    Ok(Endpoint::from_shared(uri).map_err(err)?.connect_lazy())
}

impl Interceptor {
    pub(crate) async fn new(
        target: &InterceptorTarget,
        cancel: &CancellationToken,
    ) -> Result<Self, FakeServerError> {
        let mut regs = [None, None];
        for (slot, reg) in regs.iter_mut().zip([&target.validate, &target.post_commit]) {
            if let Some((name, endpoint)) = reg {
                *slot = Some(Registration {
                    name: name.clone(),
                    channel: connect(endpoint, cancel).await?,
                });
            }
        }
        let [validate, post_commit] = regs;
        let signer = match &target.jwt {
            None => None,
            Some(jwt) => {
                let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(err)?;
                Some(Signer {
                    key: EncodingKey::from_ed_pem(pair.serialize_pem().as_bytes()).map_err(err)?,
                    public_pem: pair.public_key_pem(),
                    jwt: jwt.clone(),
                })
            }
        };
        Ok(Self {
            validate,
            post_commit,
            signer,
        })
    }

    pub(crate) fn public_key_pem(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.public_pem.as_str())
    }

    pub(crate) fn has_post_commit(&self) -> bool {
        self.post_commit.is_some()
    }

    fn bearer(&self, name: &str) -> Option<String> {
        let s = self.signer.as_ref()?;
        let iat = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("openshell-ext+jwt".to_owned());
        header.kid = Some(s.jwt.kid.clone());
        let claims = serde_json::json!({
            "iss": format!("openshell-gateway:{}", s.jwt.gateway_id),
            "aud": format!("urn:openshell:extension:interceptor:{name}"),
            "caller_kind": "gateway",
            "iat": iat,
            "exp": iat.saturating_add(300),
        });
        jsonwebtoken::encode(&header, &claims, &s.key).ok()
    }

    async fn call(
        &self,
        reg: &Registration,
        method: &str,
        principal: &Caller,
        phase: gi::interceptor_evaluation::Phase,
    ) -> Result<gi::InterceptorResult, Status> {
        let eval = gi::InterceptorEvaluation {
            interceptor_name: reg.name.clone(),
            binding_id: binding_id(method, &phase),
            service: crate::render::bindings::service_of(method).to_owned(),
            method: method.to_owned(),
            principal: HashMap::from([
                ("kind".to_owned(), "operator".to_owned()),
                ("provider".to_owned(), "mtls".to_owned()),
                ("subject".to_owned(), principal.subject.clone()),
                (
                    "certificate_sha256".to_owned(),
                    principal.certificate_sha256.clone(),
                ),
            ]),
            phase: Some(phase),
        };
        let mut req = tonic::Request::new(eval);
        if let Some(token) = self.bearer(&reg.name) {
            let value = format!("Bearer {token}")
                .parse()
                .map_err(|_| Status::internal("bad bearer"))?;
            req.metadata_mut().insert("authorization", value);
        }
        let mut client = GatewayInterceptorClient::new(reg.channel.clone());
        match tokio::time::timeout(TIMEOUT, client.evaluate(req)).await {
            Ok(Ok(r)) => Ok(r.into_inner()),
            Ok(Err(s)) => Err(s),
            Err(_) => Err(Status::deadline_exceeded("interceptor timed out")),
        }
    }

    /// `VALIDATE`; `Ok` when allowed or when no validate interceptor is configured.
    pub(crate) async fn validate(
        &self,
        method: &str,
        full_name: &str,
        bytes: &[u8],
        who: &Caller,
    ) -> Result<(), Status> {
        let Some(reg) = &self.validate else {
            return Ok(());
        };
        let phase = gi::interceptor_evaluation::Phase::Validate(gi::ValidateEvaluation {
            proposed_operation: Some(json::proto_struct(full_name, bytes)),
            current_state: None,
        });
        match self.call(reg, method, who, phase).await {
            Ok(r) if r.allowed => Ok(()),
            Ok(r) => Err(Status::new(code_of(&r.status_code), r.reason)),
            Err(e) => Err(Status::permission_denied(format!(
                "gateway interceptor '{}' failed closed: {}",
                reg.name,
                e.message()
            ))),
        }
    }

    /// `POST_COMMIT`, fail-open: the outcome is ignored.
    pub(crate) async fn post_commit(
        &self,
        method: &str,
        full_name: &str,
        bytes: &[u8],
        who: &Caller,
    ) {
        let Some(reg) = &self.post_commit else { return };
        let phase = gi::interceptor_evaluation::Phase::PostCommit(gi::PostCommitEvaluation {
            committed_response: Some(json::proto_struct(full_name, bytes)),
        });
        let _ = self.call(reg, method, who, phase).await;
    }
}

fn code_of(name: &str) -> Code {
    match name {
        "INVALID_ARGUMENT" => Code::InvalidArgument,
        "FAILED_PRECONDITION" => Code::FailedPrecondition,
        "UNAUTHENTICATED" => Code::Unauthenticated,
        _ => Code::PermissionDenied,
    }
}

/// The binding id Fort's interceptor manifest declares for `method` and the phase (design/07
/// §2.3): `arc-v-<method kebab>` for validate, `arc-pc-<method kebab>` for post-commit.
fn binding_id(method: &str, phase: &gi::interceptor_evaluation::Phase) -> String {
    let prefix = match phase {
        gi::interceptor_evaluation::Phase::PostCommit(_) => "arc-pc-",
        _ => "arc-v-",
    };
    method.chars().fold(prefix.to_owned(), |mut id, c| {
        if c.is_ascii_uppercase() && !id.ends_with('-') {
            id.push('-');
        }
        id.push(c.to_ascii_lowercase());
        id
    })
}
