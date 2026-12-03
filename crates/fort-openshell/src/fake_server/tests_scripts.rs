//! The test reads and scripts the gateway client's tests use (M08b, owner decision E1 on
//! PR #148): stored credentials, ending and warning open watches, counting bearer headers, and
//! the `GetProvider` RPC.

use std::time::Duration;

use tonic::Code;
use tonic::codec::Streaming;

use super::tests_support::*;
use crate::pb::openshell::v1;
use v1::sandbox_stream_event::Payload;

fn watch(cursor: &str) -> v1::WatchSandboxRequest {
    v1::WatchSandboxRequest {
        workspace_scope: ws(WS),
        sandbox: "w1".to_owned(),
        follow_status: true,
        follow_events: true,
        resume_after_cursor: cursor.to_owned(),
        ..Default::default()
    }
}

async fn next(s: &mut Streaming<v1::SandboxStreamEvent>) -> Option<v1::SandboxStreamEvent> {
    tokio::time::timeout(Duration::from_secs(5), s.message())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn openshell_server_provider_credentials_and_get_provider() {
    let (s, mut c) = with_sandbox("p1").await;
    let mut p = provider("github", "MARKER-1");
    p.metadata.as_mut().unwrap().labels = map(&[("fort.io/managed", "true")]);
    let create = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(p),
        ..Default::default()
    };
    c.create_provider(create).await.unwrap();
    let creds = s.provider_credentials(WS, "github").unwrap();
    assert_eq!(creds.get("token").map(String::as_str), Some("MARKER-1"));
    assert!(s.provider_credentials(WS, "nope").is_none());

    let get = |name: &str| v1::GetProviderRequest {
        workspace_scope: ws(WS),
        name: name.to_owned(),
    };
    let got = c.get_provider(get("github")).await.unwrap().into_inner();
    let got = got.provider.unwrap();
    assert!(got.credentials.is_empty(), "never returned");
    assert_eq!(
        (got.r#type.as_str(), got.metadata.unwrap().labels.len()),
        ("github", 1)
    );
    let err = c.get_provider(get("nope")).await.unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    s.fail_next("GetProvider", Code::Unavailable, "down", 1);
    let err = c.get_provider(get("github")).await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "scripted faults apply");
    let mut user = client_as(&s, Who::User).await;
    let err = user.get_provider(get("github")).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated, "operator only");
}

#[tokio::test]
async fn openshell_server_end_and_warn_watches() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut live = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut live).await.unwrap();
    s.warn_watches(WS, "w1", "lagged").unwrap();
    let warned = next(&mut live).await.unwrap();
    assert!(matches!(warned.payload, Some(Payload::Warning(w)) if w.message == "lagged"));
    s.emit_event(WS, "w1", "e1", "m").unwrap();
    let cursor = next(&mut live).await.unwrap().cursor;
    assert_eq!(s.end_watches(WS, "w1").unwrap(), 1);
    assert!(
        next(&mut live).await.is_none(),
        "the open watch ends cleanly"
    );
    s.emit_event(WS, "w1", "e2", "m").unwrap();
    let mut again = c.watch_sandbox(watch(&cursor)).await.unwrap().into_inner();
    next(&mut again).await.unwrap();
    let Some(Payload::Event(e)) = next(&mut again).await.unwrap().payload else {
        panic!("the history is kept")
    };
    assert_eq!(e.reason, "e2");
    assert!(s.end_watches(WS, "nope").is_err());
}

#[tokio::test]
async fn openshell_server_counts_authorization_headers() {
    let (s, mut c) = with_sandbox("w1").await;
    c.get_gateway_info(v1::GetGatewayInfoRequest {})
        .await
        .unwrap();
    assert_eq!(s.authorization_headers(), 0);
    let c = s.certs();
    let tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(&c.ca_pem))
        .identity(tonic::transport::Identity::from_pem(
            &c.operator_cert_pem,
            &c.operator_key_pem,
        ))
        .domain_name(c.server_name.clone());
    let channel = tonic::transport::Endpoint::from_shared(s.endpoint())
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut bearer = OpenShellClient::with_interceptor(channel, |mut r: tonic::Request<()>| {
        r.metadata_mut()
            .insert("authorization", "Bearer x".parse().unwrap());
        Ok(r)
    });
    bearer
        .get_gateway_info(v1::GetGatewayInfoRequest {})
        .await
        .unwrap();
    assert_eq!(s.authorization_headers(), 1);
}
