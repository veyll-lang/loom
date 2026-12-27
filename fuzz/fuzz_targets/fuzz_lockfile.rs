#![no_main]
use libfuzzer_sys::fuzz_target;
use loom_core::{detect_lockfile_conflicts, extract_conflict_hints, VeylLockfile};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = detect_lockfile_conflicts(s);
        let _ = extract_conflict_hints(s);
        let _ = toml::from_str::<VeylLockfile>(s);
    }
});
