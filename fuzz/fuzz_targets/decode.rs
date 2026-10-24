//! The decoder under every claim: the first byte chooses the document kind, the rest is the
//! document. See `harness::decode` for the properties.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((kind, text)) = fuaran_program_fuzz_harness::split(data) {
        fuaran_program_fuzz_harness::decode(kind, text);
    }
});
