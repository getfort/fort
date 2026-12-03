use proptest::prelude::*;
use ulid::Ulid;

use super::{
    AgentId, AgentRef, ApprovalId, BundleHash, EngineId, Generation, OrgId, ProjectId, SandboxId,
};
use crate::policy_ir::{AgentName, ProjectName};

proptest! {
    // design/09 I-6: ids parse back from both cases.
    #[test]
    fn ids_round_trip_lowercase_and_uppercase(ms in 0u64..(1 << 48), rand: u128) {
        let id = ApprovalId::from_ulid(Ulid::from_parts(ms, rand));
        let upper = id.to_string();
        prop_assert_eq!(upper.clone(), upper.to_ascii_uppercase());
        prop_assert_eq!(upper.parse::<ApprovalId>().unwrap(), id);
        prop_assert_eq!(id.to_lowercase().parse::<ApprovalId>().unwrap(), id);
        let json = serde_json::to_string(&id).unwrap();
        prop_assert_eq!(serde_json::from_str::<ApprovalId>(&json).unwrap(), id);
        let lower_json = format!("\"{}\"", id.to_lowercase());
        prop_assert_eq!(serde_json::from_str::<ApprovalId>(&lower_json).unwrap(), id);
    }

    #[test]
    fn bundle_hash_round_trips(bytes: [u8; 32]) {
        let h = BundleHash::from_bytes(bytes);
        prop_assert_eq!(h.to_string().parse::<BundleHash>().unwrap(), h);
        let json = serde_json::to_string(&h).unwrap();
        prop_assert_eq!(serde_json::from_str::<BundleHash>(&json).unwrap(), h);
    }
}

#[test]
fn ulid_ids_reject_bad_text() {
    for bad in [
        "",
        "01JB8Z5Q3W4X6Y7Z8A9BCDEFG",
        "01JB8Z5Q3W4X6Y7Z8A9BCDEFGHX",
        "8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "01JB8Z5Q3W4X6Y7Z8A9BCDEF!H",
        "01JB8Z5Q3W4X6Y7Z8A9BCDEFGI",
        "O1JB8Z5Q3W4X6Y7Z8A9BCDEFGH",
    ] {
        assert!(bad.parse::<AgentId>().is_err(), "{bad:?} accepted");
        assert!(
            serde_json::from_str::<AgentId>(&format!("\"{bad}\"")).is_err(),
            "{bad:?} accepted"
        );
    }
}

#[test]
fn bundle_hash_text_forms() {
    let h = BundleHash::from_bytes([0x0f; 32]);
    assert_eq!(h.to_string(), "0f".repeat(32));
    assert_eq!(h.prefixed(), format!("sha256:{}", "0f".repeat(32)));
    assert_eq!(BundleHash::NONE.to_string(), "0".repeat(64));
    assert!(format!("{h:?}").starts_with("BundleHash("));
    assert!("0F".repeat(32).parse::<BundleHash>().is_err());
    assert!(
        format!("sha256:{}", "0f".repeat(32))
            .parse::<BundleHash>()
            .is_err()
    );
}

#[test]
fn generation_range() {
    assert!(Generation::new(0).is_err());
    assert_eq!(Generation::new(1).unwrap(), Generation::FIRST);
    assert_eq!(Generation::new((1 << 53) - 1).unwrap(), Generation::MAX);
    assert!(Generation::new(1 << 53).is_err());
    assert_eq!(Generation::FIRST.next().unwrap().get(), 2);
    assert_eq!(Generation::new(42).unwrap().to_string(), "42");
    assert_eq!(Generation::MAX.next(), None);
    assert!(serde_json::from_str::<Generation>("0").is_err());
    assert_eq!(serde_json::from_str::<Generation>("3").unwrap().get(), 3);
}

#[test]
fn string_ids_validate() {
    assert!(SandboxId::new("5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90").is_ok());
    assert!(SandboxId::new("").is_err());
    assert!(SandboxId::new("has space").is_err());
    assert!(SandboxId::new("x".repeat(129)).is_err());
    assert_eq!(OrgId::default().as_str(), "default");
    assert!(OrgId::new("Default").is_err());
    assert!(EngineId::new("cedar@4.14.0").is_ok());
    assert!(EngineId::new("reference@1").is_ok());
    for bad in ["cedar", "@4.14", "cedar@", "Cedar@4", "cedar@4 1"] {
        assert!(EngineId::new(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn agent_ref_round_trips_and_keys() {
    let r = AgentRef {
        id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse::<AgentId>().unwrap(),
        project_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ".parse::<ProjectId>().unwrap(),
        project_name: ProjectName::new("sre").unwrap(),
        name: AgentName::new("sre-agent").unwrap(),
    };
    assert_eq!(r.key().to_string(), "sre/sre-agent");
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<AgentRef>(&json).unwrap(), r);
    let extra = json.replacen('{', r#"{"x":1,"#, 1);
    assert!(serde_json::from_str::<AgentRef>(&extra).is_err());
}

#[test]
fn parse_upper_requires_canonical_uppercase() {
    let id = AgentId::parse_upper("01JB8Z5Q3W4X6Y7Z8A9BCDEFGH").unwrap();
    assert_eq!(id.to_string(), "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH");
    assert!(AgentId::parse_upper("01jb8z5q3w4x6y7z8a9bcdefgh").is_err());
    assert!(AgentId::parse_upper("8ZZZZZZZZZZZZZZZZZZZZZZZZZ").is_err());
}
