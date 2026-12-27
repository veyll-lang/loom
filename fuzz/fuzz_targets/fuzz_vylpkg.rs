#![no_main]
use libfuzzer_sys::fuzz_target;
use loom_core::{inspect_archive_with_limit, MAX_UNPACKED_ARCHIVE_BYTES};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_archive_with_limit(data, MAX_UNPACKED_ARCHIVE_BYTES);
});
