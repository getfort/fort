//! The OTLP receiver's decoder and mapping (MCP-005, design/12 §7) on arbitrary bytes: any
//! input is either not a request or maps to a batch, and never panics or hangs.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = fort_openshell::otlp::fuzz_map(data);
});
