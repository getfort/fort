//! The strict YAML dialect (design/01 §2.2, POL-021) on arbitrary input: never panics, and
//! every refusal carries at least one diagnostic.

#![no_main]

use fort_core::policy_ir::RepoPath;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(file) = RepoPath::new("fuzz.yaml") else {
        return;
    };
    if let Err(diags) = fort_warden_policy::yaml::parse(&file, text) {
        assert!(!diags.is_empty());
    }
});
