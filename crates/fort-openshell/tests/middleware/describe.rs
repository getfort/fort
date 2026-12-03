use fort_testkit::supervisor::{Claims, Gateway, contract_gateway};

use crate::support::{Harness, NOW, Options, SANDBOX};

const CONTRACT: &str = "openshell.supervisor-middleware.contract";

// contract: ENF-020 (Describe: protocol 1.0, the contract capability supported and required, one
// HTTP_REQUEST/PRE_CREDENTIALS binding, the configured audience; a gateway lacking the
// capability is refused)
#[tokio::test]
async fn enf_020_describe() {
    let mut h = Harness::start(Options::default()).await;
    let m = h.sup.describe(NOW).await.unwrap();
    insta::assert_debug_snapshot!("enf_020_manifest", m);

    let token = h.sup.token(&Claims::gateway(NOW)).unwrap();
    let cases = [
        (None, "gateway metadata missing"),
        (
            Some(Gateway {
                protocol: (2, 0),
                ..contract_gateway()
            }),
            "unsupported middleware protocol 2.0",
        ),
        (
            Some(Gateway {
                supported: vec![],
                required: vec![],
                ..contract_gateway()
            }),
            "gateway lacks capability",
        ),
        (
            Some(Gateway {
                required: vec![CONTRACT.into(), "x.other".into()],
                ..contract_gateway()
            }),
            "gateway requires unsupported capability x.other",
        ),
    ];
    for (gateway, message) in cases {
        let err = h
            .sup
            .client
            .describe(Some(&token), gateway.as_ref())
            .await
            .unwrap_err();
        assert_eq!(err.code, "FailedPrecondition", "{message}");
        assert!(err.message.contains(message), "{}: {message}", err.message);
    }
    // A higher minor version is accepted; a supervisor may call Describe too.
    let minor = Gateway {
        protocol: (1, 3),
        ..contract_gateway()
    };
    assert!(
        h.sup
            .client
            .describe(Some(&token), Some(&minor))
            .await
            .is_ok()
    );
    let sup_token = h.sup.token(&Claims::supervisor(SANDBOX, NOW)).unwrap();
    assert!(
        h.sup
            .client
            .describe(Some(&sup_token), Some(&contract_gateway()))
            .await
            .is_ok()
    );
    h.shutdown.cancel();
}
