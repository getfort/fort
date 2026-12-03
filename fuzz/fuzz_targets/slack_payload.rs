//! Slack Socket Mode envelopes and button values (design/03 §3.7) on arbitrary bytes: the
//! envelope check and the MAC check never panic, and nothing fuzzed verifies as a button.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fort_notify_slack::fuzz_payload(data);
});
