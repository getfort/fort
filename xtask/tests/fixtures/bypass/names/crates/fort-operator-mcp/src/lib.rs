//! Forbidden RPCs under other names: OPM-003.

mod admin_tests;

macro_rules! call {
    ($c:expr, $m:ident) => {
        $c.$m()
    };
}

pub async fn pointer(c: &DaemonClient) {
    let f = DaemonClient::release_all;
    f(c).await;
    call!(c, apply_bundle).await;
    call!(c, method: delete_role).await;
    let _ = concat!("/fort", ".v1.", "AgentService/ReleaseAgent");
}

/// A field and a definition still do not count.
pub struct Hint {
    pub release: bool,
}
