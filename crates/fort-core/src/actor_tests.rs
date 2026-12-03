use ulid::Ulid;

use super::ActorRef;
use crate::ids::PrincipalId;

#[test]
fn constructors_produce_valid_forms() {
    let id = PrincipalId::from_ulid(Ulid::from_parts(1_792_656_000_000, 42));
    let p = ActorRef::principal(id);
    assert_eq!(p.as_str(), format!("principal:{id}"));
    assert_eq!(p.principal_id(), Some(id));
    assert_eq!(ActorRef::new(p.as_str()).unwrap(), p);

    assert_eq!(
        ActorRef::break_glass(u32::MAX).as_str(),
        "break-glass:4294967295"
    );
    assert!(ActorRef::system().is_system());
    assert!(!ActorRef::break_glass(0).is_system());
    assert!(!p.is_system());
    assert_eq!(ActorRef::plugin("jira2").unwrap().as_str(), "plugin:jira2");
    assert_eq!(ActorRef::system().principal_id(), None);
}

#[test]
fn rejects_malformed_actors() {
    for bad in [
        "",
        "System",
        "principal:01jb8z5q3w4x6y7z8a9bcdefgh", // lowercase
        "principal:01JB8Z5Q3W4X6Y7Z8A9BCDEFG",  // 25 chars
        "principal:01JB8Z5Q3W4X6Y7Z8A9BCDEFGI", // I is not Crockford
        "break-glass:",
        "break-glass:12345678901",
        "break-glass:-1",
        "plugin:a",
        "principal:8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "break-glass:007",
        "break-glass:4294967296",
        "plugin:1abc",
        "plugin:abc-def",
        "plugin:abcdefghijklmnopqrstuvwxy",
        "user:01JB8Z5Q3W4X6Y7Z8A9BCDEFGH",
    ] {
        assert!(ActorRef::new(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn serde_validates() {
    let a: ActorRef = serde_json::from_str("\"break-glass:0\"").unwrap();
    assert_eq!(serde_json::to_string(&a).unwrap(), "\"break-glass:0\"");
    assert!(serde_json::from_str::<ActorRef>("\"root\"").is_err());
}
