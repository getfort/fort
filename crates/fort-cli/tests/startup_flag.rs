//! This old-source-compatible regression is preserved separately for a behavioral red run.
#[test]
fn cli_failed_startup_selector_is_available() {
    let result = fort_cli::command().try_get_matches_from([
        "fort",
        "tool",
        "logs",
        "p/ops",
        "--failed-startup",
    ]);
    assert!(
        result.is_ok(),
        "failed startup output needs an explicit selector"
    );
}
