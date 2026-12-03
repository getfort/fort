//! The free-disk gauge on `/metrics` of a started daemon (OPS-017's metric half).

use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::support::{Install, stop};

/// `GET /metrics` over plain HTTP; the response text, or `None` if the port is not serving yet.
pub(super) async fn scrape(addr: std::net::SocketAddr) -> Option<String> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let req = b"GET /metrics HTTP/1.1\r\nHost: fortd\r\nConnection: close\r\n\r\n";
    s.write_all(req).await.ok()?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The byte count of the series `volume` with `path`, if the scrape has it.
fn free(text: &str, volume: &str, dir: &std::path::Path) -> Option<u64> {
    let want = format!(
        "fort_disk_free_bytes{{volume=\"{volume}\",path=\"{}\"}} ",
        dir.display()
    );
    let tail = &text[text.find(&want)? + want.len()..];
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

// contract: OPS-017
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_017_metrics_endpoint_shows_free_bytes() {
    // contract: OPS-017 (the metric half: the state and the ledger volumes' free bytes)
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    let dir = |db: &std::path::Path| db.parent().unwrap().to_owned();
    let (state, ledger) = (
        dir(&running.cfg.store.state_db),
        dir(&running.cfg.store.ledger_db),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut both = None;
    while both.is_none() && tokio::time::Instant::now() < deadline {
        if let Some(text) = scrape(running.cfg.metrics.listen).await
            && let (Some(s), Some(l)) =
                (free(&text, "state", &state), free(&text, "ledger", &ledger))
        {
            both = Some((s, l));
        }
        if both.is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let (s, l) = both.expect("both series are on /metrics");
    assert!(s > 0 && l > 0, "positive byte counts");
    stop(running).await;
}
