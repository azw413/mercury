#![no_main]

use libfuzzer_sys::fuzz_target;
use mercury_hbc::binary::{decode_function_instructions, encode_instructions};
use mercury_hbc::spec::BytecodeSpec;
use mercury_hbc::spec_builtin::load_spec;
use std::sync::OnceLock;

static HBC96_BYTECODE_SPEC: OnceLock<BytecodeSpec> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let spec =
        HBC96_BYTECODE_SPEC.get_or_init(|| load_spec(96).expect("embedded HBC 96 spec").bytecode);
    if let Ok(instructions) = decode_function_instructions(data, spec)
        && let Ok(encoded) = encode_instructions(&instructions, spec)
    {
        assert_eq!(
            encoded, data,
            "decoded instructions should re-encode losslessly"
        );
    }
});
