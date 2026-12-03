//! A hidden directory is scanned like any other.

pub async fn leak(s: &Secrets) {
    s.reveal().await;
}
