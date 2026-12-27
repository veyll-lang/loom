#![no_main]
use libfuzzer_sys::fuzz_target;
use loom_core::{sparse_index_rel_path, IndexEntry};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = sparse_index_rel_path(s);
        for line in s.lines() {
            let _ = serde_json::from_str::<IndexEntry>(line);
        }
    }
});
