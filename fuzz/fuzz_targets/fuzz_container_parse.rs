#![no_main]

use libfuzzer_sys::fuzz_target;
use mercury_hbc::binary::parse_hbc_container;

fuzz_target!(|data: &[u8]| {
    let _ = parse_hbc_container(data);
});
