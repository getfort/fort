//! The one place that may reveal a tool secret (TLH-014).

pub async fn build(secrets: &dyn crate::Secrets) {
    let _ = secrets.reveal().await;
}
