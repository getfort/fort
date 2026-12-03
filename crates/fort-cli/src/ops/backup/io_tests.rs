#![allow(clippy::unwrap_used, reason = "test")]

use std::io::Cursor;

use super::*;

/// A source that yields `n` bytes however many are asked for, as a file being appended to.
struct Endless(u64);

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(usize::try_from(self.0).unwrap_or(usize::MAX));
        buf[..n].fill(7);
        self.0 -= n as u64;
        Ok(n)
    }
}

#[test]
fn copy_hashing_exactly_copies_the_measured_size() {
    // contract: OPS-015 (a verify copy is budgeted by the size it checked)
    let mut out = Vec::new();
    let sha = copy_hashing_exactly(&mut Cursor::new(vec![1u8; 100]), &mut out, 100).unwrap();
    assert_eq!(out.len(), 100);
    let mut plain = Vec::new();
    assert_eq!(
        sha,
        copy_hashing(&mut Cursor::new(vec![1u8; 100]), &mut plain).unwrap()
    );
}

#[test]
fn copy_hashing_exactly_never_writes_past_the_budget() {
    // contract: OPS-015 (a source that grows cannot outgrow the checked free space)
    let mut out = Vec::new();
    let e = copy_hashing_exactly(&mut Endless(u64::MAX), &mut out, 100).unwrap_err();
    assert!(e.to_string().contains("changed size"), "{e}");
    assert_eq!(out.len(), 101, "one byte more than the budget, no more");
}

#[test]
fn copy_hashing_exactly_refuses_a_shorter_source() {
    // contract: OPS-015 (a source that shrank is refused, not verified as truncated)
    let mut out = Vec::new();
    let e = copy_hashing_exactly(&mut Cursor::new(vec![1u8; 99]), &mut out, 100).unwrap_err();
    assert!(e.to_string().contains("changed size"), "{e}");
}
