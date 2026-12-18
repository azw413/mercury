use mercury_hbc::{
    Error, SourceKind, SourceLanguage, SwcModule,
    ast::*,
    binary::{
        DecodedInstruction, DecodedOperand, MinimalFunction, MinimalModule, build_minimal_module,
        parse_hbc_container,
    },
    decompile, spec_builtin,
};

#[test]
fn committed_compiler_fixture_decompiles_to_real_nodes_and_prints_valid_js() {
    let module = decompile(include_bytes!("fixtures/control_flow.hbc")).unwrap();
    assert!(matches!(module.program, Program::Script(_)));
    let text = module.print();
    assert!(text.contains("while(true)") || text.contains("while (true)"));
    assert!(text.contains("switch"));
    assert!(text.contains("calculate"));
    SwcModule::parse(
        "decompiled.js",
        &text,
        SourceLanguage::JavaScript,
        SourceKind::Script,
    )
    .unwrap();
    assert_eq!(text, module.print());
}

#[test]
fn malformed_or_other_version_bytecode_is_rejected() {
    assert!(decompile(&[]).is_err());
    let mut bytes = include_bytes!("fixtures/control_flow.hbc").to_vec();
    bytes[8..12].copy_from_slice(&94u32.to_le_bytes());
    assert!(matches!(
        decompile(&bytes),
        Err(Error::Version {
            expected: 96,
            actual: 94
        })
    ));
    bytes[8..12].copy_from_slice(&96u32.to_le_bytes());
    bytes[0] = 0;
    assert!(matches!(decompile(&bytes), Err(Error::Bytecode(_))));
}

#[test]
fn invalid_string_and_entry_function_references_are_rejected() {
    let bytes = include_bytes!("fixtures/control_flow.hbc").to_vec();
    let parsed = parse_hbc_container(&bytes).expect("fixture container should parse");

    let mut invalid_strings = bytes.clone();
    let (entries, _) =
        invalid_strings[parsed.section_boundaries.small_string_table.clone()].as_chunks_mut::<4>();
    for entry in entries {
        let raw = u32::from_le_bytes(*entry);
        *entry = (raw | 0x00ff_fffe).to_le_bytes();
    }
    assert!(matches!(
        decompile(&invalid_strings),
        Err(Error::Bytecode(message)) if message.contains("invalid string")
    ));

    let mut invalid_entry = bytes;
    invalid_entry[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decompile(&invalid_entry),
        Err(Error::Bytecode(message)) if message.contains("invalid entry function")
    ));
}

#[test]
fn oversized_environment_metadata_is_rejected_without_allocation() {
    fn instruction(name: &str, operands: Vec<DecodedOperand>) -> DecodedInstruction {
        DecodedInstruction {
            offset: 0,
            opcode: 0,
            name: name.into(),
            operands,
            size: 0,
        }
    }

    let spec = spec_builtin::load_spec(98).expect("embedded HBC 98 spec");
    let module = MinimalModule {
        version: 98,
        global_code_index: 0,
        strings: Vec::new(),
        string_kinds: Vec::new(),
        literal_value_buffer: Vec::new(),
        object_key_buffer: Vec::new(),
        object_value_buffer: Vec::new(),
        object_shape_table: Vec::new(),
        reg_exps: Vec::new(),
        num_string_switch_imms: 0,
        functions: vec![MinimalFunction {
            trailing_tables: Vec::new(),
            name: "global".into(),
            param_count: 1,
            frame_size: 3,
            environment_size: 0,
            prohibit_invoke: 2,
            strict_mode: false,
            exception_handlers: Vec::new(),
            instructions: vec![
                instruction(
                    "CreateTopLevelEnvironment",
                    vec![DecodedOperand::U8(0), DecodedOperand::U32(u32::MAX)],
                ),
                instruction("LoadConstUndefined", vec![DecodedOperand::U8(1)]),
                instruction("Ret", vec![DecodedOperand::U8(1)]),
            ],
        }],
    };
    let bytes = build_minimal_module(&module, &spec.bytecode)
        .expect("oversized-environment fixture should build");
    assert!(matches!(
        decompile(&bytes),
        Err(Error::Unsupported(message)) if message.contains("environment slot budget exceeded")
    ));
}
