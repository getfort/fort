//! `fort down` (design/11 §2.1): stops and disables the gateway, then `fortd`, and changes no
//! file. `fort-firewall` keeps running and enabled: tool containers outlive the daemons
//! (design/06 §3.3), and its stop would delete the `inet fort` table that still restricts them.

use std::time::Duration;

use super::super::sys::{Cmd, Sys, bin, must};
use super::UpError;

/// The units `down` stops, in order.
pub const STOPPED: [&str; 2] = ["openshell-gateway.service", "fortd.service"];
const DEADLINE: Duration = Duration::from_mins(2);

/// Stops and disables [`STOPPED`].
pub fn down(sys: &dyn Sys) -> Result<(), UpError> {
    if sys.euid() != 0 {
        return Err(UpError::DownNotRoot);
    }
    for verb in ["stop", "disable"] {
        for unit in STOPPED {
            must(
                sys,
                &Cmd::with_deadline(bin::SYSTEMCTL, &[verb, unit], DEADLINE),
            )?;
        }
    }
    Ok(())
}
