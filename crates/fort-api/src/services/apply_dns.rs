//! The apply-time hostname check over the system resolver (design/01 §3.4, W0603). A lookup that
//! fails or times out only drops the warning; it never blocks a validate or an apply (§4).

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Duration;

use fort_config::policy::PolicyConfig;
use fort_warden_policy::{DnsCheck, DnsError};

/// [`DnsCheck`] over the system resolver, each lookup bounded by `timeout`
/// (`policy.dns_timeout`, 2 s by default, design/01 §5).
#[derive(Clone, Copy, Debug)]
pub struct SystemDns {
    /// How long one lookup may take.
    pub timeout: Duration,
}

impl SystemDns {
    /// The check with the configured `[policy]` timeout.
    pub fn from_config(policy: &PolicyConfig) -> Self {
        Self {
            timeout: policy.dns_timeout.get(),
        }
    }
}

impl Default for SystemDns {
    fn default() -> Self {
        Self::from_config(&PolicyConfig::default())
    }
}

impl DnsCheck for SystemDns {
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        // `to_socket_addrs` blocks with no timeout of its own, so it runs on a helper thread
        // and the caller waits at most `timeout`; a late answer is dropped with the channel.
        let (tx, rx) = mpsc::channel();
        let name = host.to_owned();
        std::thread::Builder::new()
            .name("fort-dns".to_owned())
            .spawn(move || {
                let got = (name.as_str(), 0)
                    .to_socket_addrs()
                    .map(|a| a.map(|s| s.ip()).collect::<Vec<_>>());
                let _ = tx.send(got);
            })
            .map_err(|_| DnsError::Failed)?;
        match rx.recv_timeout(self.timeout) {
            Ok(Ok(addrs)) => Ok(addrs),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(DnsError::Timeout),
            Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => Err(DnsError::Failed),
        }
    }
}
