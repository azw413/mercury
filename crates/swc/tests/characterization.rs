use std::{collections::BTreeMap, env, fmt::Write as _, fs, path::PathBuf};

use mercury_hbc::{
    HbcCompiler, SourceKind, SourceLanguage, SwcModule,
    binary::{
        DecodedInstruction, DecodedOperand, MinimalFunction, MinimalModule, build_minimal_module,
        decode_raw_module, parse_hbc_container_with_spec,
    },
    decompile,
    spec_builtin::load_spec,
};
use sha1::{Digest, Sha1};

struct SourceCase {
    name: &'static str,
    version: u32,
    source: &'static str,
    decompile_snapshot: bool,
    full_instructions: bool,
}

const CLOSURES_EXCEPTIONS_OBJECTS: &str = r#"
function outer(x) {
  let total = x;
  function add(y) { total += y; return total; }
  try {
    for (let i = 0; i < 3; i++) total = add(i);
  } catch (error) {
    total = -1;
  }
  return { total, values: [total, 2] };
}
print(outer(1));
"#;

const CALLS_AND_LITERALS: &str = r#"
function values(a, b, c, d, e, f, g, h) {
  return a + b + c + d + e + f + g + h;
}
var array = [1, 2, , 4];
var object = { alpha: 1, beta: 2 };
print(values(1, 2, 3, 4, 5, 6, 7, 8), object.alpha, array.length);
"#;

const STRING_SWITCH: &str = r#"
function classify(key) {
  switch (key) {
    case "alpha": return 1;
    case "beta": return 2;
    case "gamma": return 3;
    case "delta": return 4;
    case "epsilon": return 5;
    case "zeta": return 6;
    case "eta": return 7;
    case "theta": return 8;
    case "iota": return 9;
    case "kappa": return 10;
    default: return -1;
  }
}
print(classify("beta"));
"#;

const SOURCE_CASES: &[SourceCase] = &[
    SourceCase {
        name: "closures_exceptions_objects",
        version: 96,
        source: CLOSURES_EXCEPTIONS_OBJECTS,
        decompile_snapshot: true,
        full_instructions: true,
    },
    SourceCase {
        name: "calls_and_literals",
        version: 96,
        source: CALLS_AND_LITERALS,
        decompile_snapshot: true,
        full_instructions: true,
    },
    SourceCase {
        name: "string_switch_hbc98",
        version: 98,
        source: STRING_SWITCH,
        decompile_snapshot: true,
        full_instructions: true,
    },
    SourceCase {
        name: "register_pressure",
        version: 96,
        source: include_str!("fixtures/register_pressure.js.txt"),
        decompile_snapshot: false,
        full_instructions: false,
    },
];

fn compile_text(name: &str, source: &str, version: u32) -> Vec<u8> {
    let module = SwcModule::parse(name, source, SourceLanguage::JavaScript, SourceKind::Script)
        .expect("characterization source should parse");
    HbcCompiler::new(version)
        .compile(&module)
        .expect("characterization source should compile")
}

fn compile_source(case: &SourceCase) -> Vec<u8> {
    compile_text(case.name, case.source, case.version)
}

fn wide_call_source() -> String {
    let arguments = (1..=260)
        .map(|index| index.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("function f() {{ return 0; }}\nprint(f({arguments}));\n")
}

fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn module_structure(bytes: &[u8], version: u32, full_instructions: bool) -> String {
    let spec = load_spec(version).expect("embedded spec");
    let container = parse_hbc_container_with_spec(bytes, &spec.container)
        .expect("characterization container should parse");
    let raw = decode_raw_module(&container, bytes, &spec.bytecode)
        .expect("characterization container should decode");
    let mut out = String::new();
    writeln!(out, "version={version}").unwrap();
    writeln!(out, "byte_length={}", bytes.len()).unwrap();
    writeln!(out, "sha1={}", sha1_hex(bytes)).unwrap();
    writeln!(out, "function_count={}", raw.functions.len()).unwrap();
    writeln!(out, "string_count={}", container.header.string_count).unwrap();
    writeln!(
        out,
        "overflow_string_count={}",
        container.header.overflow_string_count
    )
    .unwrap();
    writeln!(
        out,
        "literal_value_buffer_size={}",
        container.header.literal_value_buffer_size
    )
    .unwrap();
    writeln!(
        out,
        "object_key_buffer_size={}",
        container.header.obj_key_buffer_size
    )
    .unwrap();
    writeln!(
        out,
        "object_value_buffer_size={}",
        container.header.obj_value_buffer_size
    )
    .unwrap();

    for function in &raw.functions {
        writeln!(
            out,
            "function index={} offset={} bytecode_size={} params={} frame={} env={} prohibit_invoke={} strict={} exceptions={}",
            function.function_index,
            function.offset,
            function.bytecode_size_in_bytes,
            function.param_count,
            function.frame_size,
            function.environment_size,
            function.flags.prohibit_invoke,
            function.flags.strict_mode,
            function.exception_handlers.len(),
        )
        .unwrap();
        let instruction_stream = function
            .instructions
            .iter()
            .map(|instruction| {
                format!(
                    "{:04x}: {:02x} {} {:?}",
                    instruction.offset, instruction.opcode, instruction.name, instruction.operands
                )
            })
            .collect::<Vec<_>>();
        writeln!(out, "  instruction_count={}", function.instructions.len()).unwrap();
        writeln!(
            out,
            "  instruction_stream_sha1={}",
            sha1_hex(instruction_stream.join("\n").as_bytes())
        )
        .unwrap();
        if full_instructions {
            for line in &instruction_stream {
                writeln!(out, "  {line}").unwrap();
            }
        }
        let mut histogram = BTreeMap::<&str, usize>::new();
        for instruction in &function.instructions {
            *histogram.entry(instruction.name.as_str()).or_default() += 1;
        }
        write!(out, "  opcode_histogram=").unwrap();
        for (index, (name, count)) in histogram.iter().enumerate() {
            if index != 0 {
                write!(out, ",").unwrap();
            }
            write!(out, "{name}:{count}").unwrap();
        }
        writeln!(out).unwrap();
        for table in &function.switch_tables {
            writeln!(
                out,
                "  switch_table offset={} min={} max={} displacements={:?}",
                table.instruction_offset, table.min_case, table.max_case, table.displacements
            )
            .unwrap();
        }
        for table in &function.string_switch_tables {
            writeln!(
                out,
                "  string_switch_table offset={} global_index={} cases={:?}",
                table.instruction_offset, table.global_index, table.cases
            )
            .unwrap();
        }
        for handler in &function.exception_handlers {
            writeln!(
                out,
                "  exception start={} end={} target={}",
                handler.start, handler.end, handler.target
            )
            .unwrap();
        }
    }
    out
}

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("characterization")
        .join(name)
}

fn assert_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if env::var_os("MERCURY_UPDATE_CHARACTERIZATION").is_some() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create characterization snapshot directory");
        }
        fs::write(&path, actual).expect("update characterization snapshot");
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "failed to read characterization snapshot {}: {error}; run with MERCURY_UPDATE_CHARACTERIZATION=1 to refresh it",
            path.display()
        )
    });
    assert_eq!(
        actual,
        expected,
        "characterization snapshot {} changed; inspect the diff and refresh it intentionally with MERCURY_UPDATE_CHARACTERIZATION=1",
        path.display()
    );
}

fn instruction(name: &str, operands: Vec<DecodedOperand>) -> DecodedInstruction {
    DecodedInstruction {
        offset: 0,
        opcode: 0,
        name: name.into(),
        operands,
        size: 0,
    }
}

fn generator_async_module() -> Vec<u8> {
    let spec = load_spec(96).expect("embedded HBC 96 spec");
    let spawn_async = spec
        .bytecode
        .builtin_index("spawnAsync")
        .expect("HBC 96 spawnAsync builtin");
    let spawn_async =
        u8::try_from(spawn_async).expect("spawnAsync should fit the short builtin operand");
    let module = MinimalModule {
        version: 96,
        global_code_index: 0,
        strings: Vec::new(),
        string_kinds: Vec::new(),
        literal_value_buffer: Vec::new(),
        object_key_buffer: Vec::new(),
        object_value_buffer: Vec::new(),
        object_shape_table: Vec::new(),
        reg_exps: Vec::new(),
        num_string_switch_imms: 0,
        functions: vec![
            MinimalFunction {
                trailing_tables: Vec::new(),
                name: "global".into(),
                param_count: 1,
                frame_size: 4,
                environment_size: 0,
                prohibit_invoke: 2,
                strict_mode: false,
                exception_handlers: Vec::new(),
                instructions: vec![
                    instruction("LoadConstUndefined", vec![DecodedOperand::U8(1)]),
                    instruction(
                        "CreateAsyncClosure",
                        vec![
                            DecodedOperand::U8(0),
                            DecodedOperand::U8(1),
                            DecodedOperand::U16(2),
                        ],
                    ),
                    instruction("Ret", vec![DecodedOperand::U8(0)]),
                ],
            },
            MinimalFunction {
                trailing_tables: Vec::new(),
                name: "generatorBody".into(),
                param_count: 1,
                frame_size: 6,
                environment_size: 0,
                prohibit_invoke: 1,
                strict_mode: false,
                exception_handlers: Vec::new(),
                instructions: vec![
                    instruction("StartGenerator", vec![]),
                    instruction(
                        "ResumeGenerator",
                        vec![DecodedOperand::U8(0), DecodedOperand::U8(1)],
                    ),
                    instruction("LoadConstUndefined", vec![DecodedOperand::U8(2)]),
                    instruction("SaveGenerator", vec![DecodedOperand::I8(0)]),
                    instruction("Ret", vec![DecodedOperand::U8(2)]),
                    instruction("CompleteGenerator", vec![]),
                ],
            },
            MinimalFunction {
                trailing_tables: Vec::new(),
                name: "asyncAdapter".into(),
                param_count: 1,
                frame_size: 12,
                environment_size: 0,
                prohibit_invoke: 1,
                strict_mode: false,
                exception_handlers: Vec::new(),
                instructions: vec![
                    instruction("ReifyArguments", vec![DecodedOperand::U8(2)]),
                    instruction("LoadConstUndefined", vec![DecodedOperand::U8(1)]),
                    instruction(
                        "CreateGeneratorClosure",
                        vec![
                            DecodedOperand::U8(0),
                            DecodedOperand::U8(1),
                            DecodedOperand::U16(1),
                        ],
                    ),
                    instruction(
                        "GetBuiltinClosure",
                        vec![DecodedOperand::U8(3), DecodedOperand::U8(spawn_async)],
                    ),
                    instruction(
                        "Call4",
                        vec![
                            DecodedOperand::U8(0),
                            DecodedOperand::U8(3),
                            DecodedOperand::U8(1),
                            DecodedOperand::U8(0),
                            DecodedOperand::U8(1),
                            DecodedOperand::U8(2),
                        ],
                    ),
                    instruction("Ret", vec![DecodedOperand::U8(0)]),
                ],
            },
        ],
    };
    build_minimal_module(&module, &spec.bytecode).expect("generator/async module should build")
}

#[test]
fn native_compiler_output_is_deterministic_and_matches_structural_characterization() {
    for case in SOURCE_CASES {
        let bytes = compile_source(case);
        assert_eq!(
            bytes,
            compile_source(case),
            "native compilation should be deterministic for {}",
            case.name
        );
        assert_snapshot(
            &format!("{}.structure.txt", case.name),
            &module_structure(&bytes, case.version, case.full_instructions),
        );
    }

    let generated = generator_async_module();
    assert_eq!(
        generated,
        generator_async_module(),
        "synthetic generator/async module construction should be deterministic"
    );
    assert_snapshot(
        "generator_async.structure.txt",
        &module_structure(&generated, 96, true),
    );

    let wide_source = wide_call_source();
    let wide = compile_text("wide_call", &wide_source, 96);
    assert_eq!(
        wide,
        compile_text("wide_call", &wide_source, 96),
        "wide-call compilation should be deterministic"
    );
    assert_snapshot(
        "wide_call.structure.txt",
        &module_structure(&wide, 96, false),
    );
}

#[test]
fn decompiler_output_is_deterministic_and_matches_golden_output() {
    for case in SOURCE_CASES {
        if !case.decompile_snapshot {
            continue;
        }
        let bytes = compile_source(case);
        let module = decompile(&bytes)
            .unwrap_or_else(|error| panic!("{} should decompile: {error}", case.name));
        let text = module.print();
        assert_eq!(
            text,
            decompile(&bytes).expect("repeated decompile").print(),
            "decompilation should be deterministic for {}",
            case.name
        );
        assert_snapshot(&format!("{}.decompiled.js", case.name), &text);
    }

    let generated = generator_async_module();
    let module = decompile(&generated).expect("synthetic generator/async module should decompile");
    let text = module.print();
    assert_snapshot("generator_async.decompiled.js", &text);

    let pressure = compile_source(
        SOURCE_CASES
            .iter()
            .find(|case| case.name == "register_pressure")
            .expect("register pressure case"),
    );
    let pressure_text = decompile(&pressure)
        .expect("register pressure module should decompile")
        .print();
    assert_snapshot(
        "register_pressure.decompiled.sha1.txt",
        &format!(
            "byte_length={}\nsha1={}\n",
            pressure_text.len(),
            sha1_hex(pressure_text.as_bytes())
        ),
    );
}

#[test]
fn mercury_generated_dispatcher_recompilation_is_characterized() {
    for case in SOURCE_CASES {
        if !case.decompile_snapshot {
            continue;
        }
        let bytes = compile_source(case);
        let module = decompile(&bytes)
            .unwrap_or_else(|error| panic!("{} should decompile: {error}", case.name));
        let recompiled = HbcCompiler::new(case.version)
            .compile(&module)
            .unwrap_or_else(|error| {
                panic!("{} decompiled output should recompile: {error}", case.name)
            });
        assert_eq!(
            recompiled,
            HbcCompiler::new(case.version)
                .compile(&module)
                .expect("repeated recompile"),
            "recompiling decompiled output should be deterministic for {}",
            case.name
        );
        assert_snapshot(
            &format!("{}.recompiled.structure.txt", case.name),
            &module_structure(&recompiled, case.version, false),
        );
    }

    let generated = generator_async_module();
    let module = decompile(&generated).expect("synthetic generator/async module should decompile");
    let recompiled = HbcCompiler::new(96)
        .compile(&module)
        .expect("generator/async decompiled output should recompile");
    assert_snapshot(
        "generator_async.recompiled.structure.txt",
        &module_structure(&recompiled, 96, false),
    );
}
