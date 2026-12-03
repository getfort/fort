//! A module in a folder named `target` is scanned like any other.

#[allow(clippy::disallowed_methods)]
pub async fn control(c: &Client, s: &Secrets) {
    c.release_all().await;
    s.reveal();
    let _ = "DELETE FROM entries";
}
