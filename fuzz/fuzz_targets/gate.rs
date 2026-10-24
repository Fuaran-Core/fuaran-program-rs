//! The gate over any decodable handler. See `harness::gate` for the properties.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        fuaran_program_fuzz_harness::gate(text);
    }
});
