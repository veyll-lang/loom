#![no_main]
use libfuzzer_sys::fuzz_target;
use loom_core::validate_scope_or_package;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_scope_or_package(s);
    }
});
