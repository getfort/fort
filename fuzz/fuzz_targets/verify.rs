//! The offline ledger verifier (design/04 §3.10, LED-015) on arbitrary export archive bytes:
//! never panics, and never calls an archive valid without having checked an entry.

#![no_main]

use ed25519_dalek::VerifyingKey;
use fort_ledger::verify::verify_tar_bytes;
use libfuzzer_sys::fuzz_target;

/// RFC 8032 §7.1 test 1, the key the ledger tests sign with.
const PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

fuzz_target!(|data: &[u8]| {
    let trusted: Vec<VerifyingKey> = VerifyingKey::from_bytes(&PUBLIC_KEY).into_iter().collect();
    for keys in [&[][..], &trusted[..]] {
        if let Ok(report) = verify_tar_bytes(data, keys, None) {
            assert!(!report.is_valid() || report.entries_checked() > 0);
        }
    }
});
