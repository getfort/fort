#![allow(clippy::unwrap_used, reason = "tests")]
use super::*;
use std::cell::Cell;

#[test]
fn con_002_generation_is_independent_noncredential() {
    // contract: CON-002
    let calls = Cell::new(0);
    let value = UiGeneration::from_source(|| {
        calls.set(calls.get() + 1);
        Some(zeroize::Zeroizing::new([0xab; 32]))
    })
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(value.text(), "ab".repeat(32));
    assert!(UiGeneration::from_source(|| None).is_none());
    assert_ne!(
        UiGeneration::generate().unwrap().text(),
        UiGeneration::generate().unwrap().text()
    );
}
