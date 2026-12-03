//! The delivery sequence's own rules (M25d): an invalid name from the server never becomes a file
//! name, and a failure after staging names the recovery command and never the password.

use std::sync::Mutex;
use std::time::SystemTime;

use fort_authn::bootstrap::InvokingUser;

use super::*;
use crate::ops::up::admin::AdminError;
use crate::ops::up::local_rpc::{Delivery, FinalizeError, Finalized};

const PW: &str = "TEMPPW-SECRET-0123456789";

struct Fake {
    username: String,
    calls: Mutex<Vec<&'static str>>,
}

#[tonic::async_trait]
impl LocalRpc for Fake {
    async fn stage(&self, _: StageRequest) -> Result<Staged, AdminError> {
        self.calls.lock().unwrap().push("stage");
        Ok(Staged::Account(StagedAccount {
            principal: PrincipalId::parse_upper("01HAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            username: self.username.clone(),
            epoch: 1,
            expires_ms: 1_792_832_405_250,
            password: Zeroizing::new(PW.to_owned()),
        }))
    }
    async fn finalize(&self, _: &PrincipalId, _: i64) -> Result<Finalized, FinalizeError> {
        self.calls.lock().unwrap().push("finalize");
        Ok(Finalized::Activated)
    }
    async fn delivery_state(&self, _: &PrincipalId) -> Result<Delivery, AdminError> {
        Err(AdminError("not used here".into()))
    }
}

fn home() -> InvokingUser {
    let n = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fld{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let meta = std::fs::metadata(&dir).unwrap();
    let (uid, gid) = {
        use std::os::unix::fs::MetadataExt as _;
        (meta.uid(), meta.gid())
    };
    InvokingUser {
        uid,
        gid,
        config_dir: dir.join(".config").join("fort"),
    }
}

// contract: AUTH-015
#[test]
fn auth_015_invalid_server_username_is_never_a_file_name() {
    let user = home();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fake = Fake {
        username: "../../evil".into(),
        calls: Mutex::new(vec![]),
    };
    let req = StageRequest::Bootstrap {
        username: "admin".into(),
    };
    let e = deliver(rt.handle(), &user, &fake, req, "https://c/auth/local/login").unwrap_err();
    let text = e.to_string();
    assert!(text.contains("fort admin local reset"), "{text}");
    assert!(!text.contains(PW), "{text}");
    assert_eq!(*fake.calls.lock().unwrap(), ["stage"], "never finalised");
    assert!(!user.config_dir.join(DIR).exists(), "nothing was written");
}

// contract: AUTH-015
#[test]
fn auth_015_stage_write_finalize_in_that_order_and_nothing_printable() {
    let user = home();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fake = Fake {
        username: "admin".into(),
        calls: Mutex::new(vec![]),
    };
    let req = StageRequest::Bootstrap {
        username: "admin".into(),
    };
    let d = deliver(rt.handle(), &user, &fake, req, "https://c/auth/local/login").unwrap();
    assert_eq!(*fake.calls.lock().unwrap(), ["stage", "finalize"]);
    assert!(!format!("{d:?}").contains(PW), "{d:?}");
    let Delivered::Written { path, .. } = d else {
        panic!("written")
    };
    assert!(std::fs::read_to_string(path).unwrap().contains(PW));
}

// contract: AUTH-015
#[test]
fn auth_015_failed_write_is_never_finalised() {
    let user = home();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fake = Fake {
        username: "admin".into(),
        calls: Mutex::new(vec![]),
    };
    // A directory where the file belongs: the write is refused, as a failed flush is.
    std::fs::create_dir_all(user.config_dir.join(DIR).join("admin.json")).unwrap();
    let req = StageRequest::Bootstrap {
        username: "admin".into(),
    };
    let e = deliver(rt.handle(), &user, &fake, req, "https://c/auth/local/login").unwrap_err();
    let text = e.to_string();
    assert!(text.contains("fort admin local reset"), "{text}");
    assert!(!text.contains(PW), "{text}");
    assert_eq!(*fake.calls.lock().unwrap(), ["stage"], "never finalised");
}
