//! One person, one local account through the real router (SPA-636, owner decision 2A): CREATE
//! names a person, a second account for that person is refused, and `AttestLocalPerson` records
//! the person of an account that has none, once, for root only.

use fort_proto::v1 as pb;
use fort_proto::v1::stage_local_account_request::Mode;
use tonic::Code;

use super::local_admin::{SVC, bootstrap, stage, world};
use super::support::{BG, H, Who, call_at};

fn create(name: &str, person: &str) -> pb::StageLocalAccountRequest {
    pb::StageLocalAccountRequest {
        mode: Mode::Create.into(),
        username: name.to_owned(),
        person: person.to_owned(),
        bindings: vec![pb::StageBinding {
            role: "viewer".to_owned(),
            scope: "global".to_owned(),
        }],
        ..pb::StageLocalAccountRequest::default()
    }
}

fn nobody() -> String {
    fort_core::PrincipalId::from_ulid(ulid::Ulid::generate()).to_string()
}

async fn attest(
    h: &H,
    who: Who<'_>,
    id: &str,
    person: &str,
) -> Result<pb::AttestLocalPersonResponse, tonic::Status> {
    let req = pb::AttestLocalPersonRequest {
        principal_id: id.to_owned(),
        person: person.to_owned(),
    };
    call_at(&h.w.deps, who, &format!("{SVC}AttestLocalPerson"), &req).await
}

// contract: APR-003 (SPA-636: CREATE names the person; one person holds one local account);
// APR-021
#[tokio::test]
async fn stage_local_account_requires_person_on_create() {
    let (h, _) = world().await;
    stage(&h, BG, &bootstrap("admin")).await.unwrap();
    for (person, why) in [("", "missing"), ("bob", "no domain"), ("bob@", "no domain")] {
        let got = stage(&h, BG, &create("bob", person)).await;
        assert_eq!(
            got.map(|_| ()).unwrap_err().code(),
            Code::InvalidArgument,
            "{why}"
        );
    }
    stage(&h, BG, &create("bob", "bob@example.com"))
        .await
        .unwrap();
    // The same person in another spelling is the same person.
    for twin in ["bob@example.com", "Bob@Example.COM"] {
        let got = stage(&h, BG, &create("bobby", twin)).await;
        assert_eq!(
            got.map(|_| ()).unwrap_err().code(),
            Code::AlreadyExists,
            "{twin}"
        );
    }
    let reissue = pb::StageLocalAccountRequest {
        mode: Mode::Reissue.into(),
        principal_id: nobody(),
        person: "x@example.com".to_owned(),
        ..pb::StageLocalAccountRequest::default()
    };
    let got = stage(&h, BG, &reissue).await;
    assert_eq!(got.map(|_| ()).unwrap_err().code(), Code::InvalidArgument);
}

// contract: APR-003 (SPA-636: root records the person of an account that has none, once; a person
// another account holds is refused; nobody but root may do it)
#[tokio::test]
async fn attest_local_person_is_root_only_and_once() {
    let (h, _) = world().await;
    let admin = stage(&h, BG, &bootstrap("admin"))
        .await
        .unwrap()
        .principal_id;
    stage(&h, BG, &create("bob", "bob@example.com"))
        .await
        .unwrap();
    let refused = attest(&h, Who::Socket(1001), &admin, "admin@example.com").await;
    assert_eq!(refused.unwrap_err().code(), Code::PermissionDenied);
    let taken = attest(&h, BG, &admin, "BOB@example.com").await;
    assert_eq!(
        taken.unwrap_err().code(),
        Code::AlreadyExists,
        "two spellings, one person"
    );
    attest(&h, BG, &admin, "admin@example.com").await.unwrap();
    let again = attest(&h, BG, &admin, "other@example.com").await;
    assert_eq!(again.unwrap_err().code(), Code::FailedPrecondition);
    let unknown = attest(&h, BG, &nobody(), "erin@example.com").await;
    assert_eq!(unknown.unwrap_err().code(), Code::NotFound);
}
