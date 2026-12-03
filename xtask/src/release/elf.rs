//! The static-binary check (card Goal): an ELF64 little-endian executable for the archive's
//! architecture, with no `PT_INTERP` (no dynamic loader) and no `DT_NEEDED` (no shared library).
//! Truncated or non-ELF input refuses.

use super::build::Arch;
use crate::report::Finding;

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;

/// What the static check reads from an ELF file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfInfo {
    /// `e_machine` (62 `x86_64`, 183 `aarch64`).
    pub machine: u16,
    /// Whether a `PT_INTERP` program header exists.
    pub interp: bool,
    /// How many `DT_NEEDED` entries `PT_DYNAMIC` holds.
    pub needed: usize,
}

fn bytes<const N: usize>(data: &[u8], at: u64) -> Result<[u8; N], String> {
    usize::try_from(at)
        .ok()
        .and_then(|at| data.get(at..at.checked_add(N)?))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .ok_or_else(|| format!("truncated ELF (offset {at})"))
}

fn u16_at(data: &[u8], at: u64) -> Result<u16, String> {
    bytes::<2>(data, at).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], at: u64) -> Result<u32, String> {
    bytes::<4>(data, at).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], at: u64) -> Result<u64, String> {
    bytes::<8>(data, at).map(u64::from_le_bytes)
}

/// Reads the header, the program headers and the `PT_DYNAMIC` entries.
pub fn inspect(data: &[u8]) -> Result<ElfInfo, String> {
    let ident = bytes::<6>(data, 0)?;
    if ident.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err("not an ELF file".to_owned());
    }
    if ident.get(4..6) != Some([2u8, 1].as_slice()) {
        return Err("not ELF64 little-endian".to_owned());
    }
    let machine = u16_at(data, 18)?;
    let phoff = u64_at(data, 32)?;
    let phentsize = u64::from(u16_at(data, 54)?);
    let phnum = u64::from(u16_at(data, 56)?);
    if phentsize < 56 {
        return Err(format!("program header size {phentsize}"));
    }
    let mut info = ElfInfo {
        machine,
        interp: false,
        needed: 0,
    };
    for n in 0..phnum {
        let at = n
            .checked_mul(phentsize)
            .and_then(|o| o.checked_add(phoff))
            .ok_or("program header offset overflows")?;
        match u32_at(data, at)? {
            PT_INTERP => info.interp = true,
            PT_DYNAMIC => {
                let offset = u64_at(data, at + 8)?;
                let size = u64_at(data, at + 32)?;
                info.needed += needed(data, offset, size)?;
            }
            _ => {}
        }
    }
    Ok(info)
}

fn needed(data: &[u8], offset: u64, size: u64) -> Result<usize, String> {
    let mut count = 0;
    let mut at = offset;
    let end = offset.checked_add(size).ok_or("PT_DYNAMIC overflows")?;
    while at < end {
        match u64_at(data, at)? {
            DT_NULL => break,
            DT_NEEDED => count += 1,
            _ => {}
        }
        at = at.checked_add(16).ok_or("PT_DYNAMIC overflows")?;
    }
    Ok(count)
}

/// Refuses `name` unless it is a static ELF for `arch`.
pub fn check(name: &str, data: &[u8], arch: Arch) -> Vec<Finding> {
    let finding = |message: String| Finding::new("RELEASE", message).at(name);
    let info = match inspect(data) {
        Ok(info) => info,
        Err(e) => return vec![finding(e)],
    };
    let mut out = Vec::new();
    if info.machine != arch.machine() {
        out.push(finding(format!(
            "e_machine {} is not {} ({})",
            info.machine,
            arch.machine(),
            arch.name()
        )));
    }
    if info.interp {
        out.push(finding(
            "has PT_INTERP: dynamically linked, not static".to_owned(),
        ));
    }
    if info.needed > 0 {
        out.push(finding(format!(
            "has {} DT_NEEDED entries: needs shared libraries, not static",
            info.needed
        )));
    }
    out
}
