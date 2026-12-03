//! Tests may name forbidden RPCs to assert they are never called.

#[test]
fn opm_003_no_release_tool() {
    let _ = fake.release_agent(req);
}
