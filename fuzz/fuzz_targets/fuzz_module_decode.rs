#![no_main]

use libfuzzer_sys::fuzz_target;
use mercury_hbc::binary::{decode_raw_module, parse_hbc_container_with_spec};
use mercury_hbc::spec::HermesSpec;
use mercury_hbc::spec_builtin::load_spec;
use std::sync::OnceLock;

static HBC96_SPEC: OnceLock<HermesSpec> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let spec = HBC96_SPEC.get_or_init(|| load_spec(96).expect("embedded HBC 96 spec"));
    if let Ok(container) = parse_hbc_container_with_spec(data, &spec.container) {
        let _ = decode_raw_module(&container, data, &spec.bytecode);
    }
});
