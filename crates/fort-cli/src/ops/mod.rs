//! Install and operations helpers behind the `ops` commands (design/11). M15a: the rendered
//! files; M15c: keys, certificates and `--rotate`; M15b1: the system layer, the prerequisite
//! checks, the path table and `fort up` S01–S04; M15e1: backup, restore, the pending
//! ledger file and the lifecycle lock.

pub mod archive;
pub mod backup;
pub mod doctor;
pub mod fsops;
mod keyfile;
#[cfg(test)]
mod keyfile_swap_tests;
mod keyguard;
pub mod keys;
pub mod lifecycle;
pub mod oflag;
pub mod pending;
pub mod pki;
pub mod prereq;
pub mod probe;
pub mod render_files;
pub mod rotate;
pub mod sys;
mod sys_keep;
pub mod up;
