//! Compiled into production through the macro above.

pub async fn admin(c: &DaemonClient) {
    c.release_all().await;
}
