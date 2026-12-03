//! `assess` (D3, D15) on hand-built `GetGatewayInfo` answers, and `ClientConfig::from_config`.

use std::time::Duration;

use fort_config::DaemonConfig;

use super::adopt::assess;
use super::{ClientConfig, ClientError};
use crate::pb::openshell::v1;

fn cfg() -> ClientConfig {
    let mut d = DaemonConfig::default();
    d.openshell.docker0_ip = "172.17.0.1".to_owned();
    ClientConfig::from_config(&d).unwrap()
}

fn ext(kind: v1::ExtensionKind, name: &str, major: u32) -> v1::NegotiatedExtensionInfo {
    v1::NegotiatedExtensionInfo {
        kind: kind.into(),
        configured_name: name.to_owned(),
        protocol_major: major,
        ..Default::default()
    }
}

fn info(fort: u32, mcp: u32) -> v1::GetGatewayInfoResponse {
    use v1::ExtensionKind::{GatewayInterceptor, SupervisorMiddleware};
    v1::GetGatewayInfoResponse {
        gateway_version: "0.1.9".to_owned(),
        extensions: vec![
            ext(GatewayInterceptor, "fort", fort),
            ext(GatewayInterceptor, "fort-audit", 1),
            ext(SupervisorMiddleware, "fort-mcp", mcp),
        ],
        ..Default::default()
    }
}

#[test]
fn info_wrong_major_not_governed() {
    let cfg = cfg();
    assert_eq!(assess(&cfg, &info(1, 1)), (true, Vec::new()));
    let (governed, missing) = assess(&cfg, &info(2, 0));
    assert!(!governed);
    assert_eq!(missing, ["fort:protocol_major", "fort-mcp:protocol_major"]);
    let mut twice = info(1, 1);
    twice
        .extensions
        .push(ext(v1::ExtensionKind::GatewayInterceptor, "fort", 2));
    assert_eq!(
        assess(&cfg, &twice).1,
        ["fort:protocol_major"],
        "every entry of a name must match"
    );
}

#[test]
fn config_from_daemon_config() {
    let c = cfg();
    assert_eq!(c.endpoint, "https://127.0.0.1:17670");
    assert_eq!((c.retry_max_attempts, c.list_page_size), (5, 1000));
    assert_eq!(c.rotation_wait, Duration::from_mins(1));
    assert_eq!(c.refresh_ready_timeout, Duration::from_secs(90));
    assert_eq!(c.host.tools_subnet.to_string(), "172.30.0.0/24");
    let err = ClientConfig::from_config(&DaemonConfig::default()).unwrap_err();
    assert!(matches!(
        err,
        ClientError::Config {
            key: "openshell.docker0_ip"
        }
    ));
}
