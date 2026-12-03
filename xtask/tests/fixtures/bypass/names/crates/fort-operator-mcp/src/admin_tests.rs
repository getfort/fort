//! Named like a test module, but compiled into the library: OPM-003.

pub async fn admin(c: &DaemonClient) {
    c.release_all().await;
}
