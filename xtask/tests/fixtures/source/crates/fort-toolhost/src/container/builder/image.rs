//! design/10 §3.3 ensure_image is part of the container builder.

async fn ensure_image(secrets: &dyn Secrets) {
    let _ = secrets.reveal().await;
}
