//! The local additions remain metadata and cannot transport credentials or complete a decision.
use fort_proto::v1::{BeginDecisionResponse, Principal, PrincipalKind};
use prost::Message;
use std::path::Path;

#[test]
fn api_002_local_wire_has_no_secret_fields() {
    // contract: API-002
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let mut compiler = protox::Compiler::new([&root]).unwrap();
    compiler
        .open_files([
            root.join("fort/v1/identity_service.proto"),
            root.join("fort/v1/approval_service.proto"),
        ])
        .unwrap();
    let pool = compiler.descriptor_pool();
    let principal = pool.get_message_by_name("fort.v1.Principal").unwrap();
    assert_eq!(
        principal
            .get_field_by_name("local_username")
            .unwrap()
            .number(),
        12
    );
    let response = pool
        .get_message_by_name("fort.v1.BeginDecisionResponse")
        .unwrap();
    assert_eq!(
        response
            .get_field_by_name("local_confirmation_uri")
            .unwrap()
            .number(),
        9
    );
    for message in [principal, response] {
        for field in message.fields() {
            assert!(
                ![
                    "password",
                    "phc",
                    "pepper",
                    "setup_ticket",
                    "proof",
                    "capability"
                ]
                .iter()
                .any(|s| field.name().contains(s))
            );
        }
    }
    let service = pool.get_service_by_name("fort.v1.ApprovalService").unwrap();
    assert!(!service.methods().any(|m| m.name().contains("Complete")));
    assert_eq!(PrincipalKind::LocalUser as i32, 5);
    let legacy = Principal::decode(&[][..]).unwrap();
    assert_eq!(legacy.local_username, "");
    let legacy = BeginDecisionResponse::decode(&[][..]).unwrap();
    assert_eq!(legacy.local_confirmation_uri, "");
}
