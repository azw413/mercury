use std::ops::Range;

use crate::binary::error::HbcParseError;
use crate::binary::functions::{
    FunctionBody, FunctionHeader, FunctionInfo, compute_function_bodies, parse_function_infos,
    parse_small_function_header, resolve_overflowed_function_headers, small_function_header_size,
};
use crate::binary::header::{FILE_HEADER_SIZE, HbcVersionedFileHeader, parse_file_header};
use crate::binary::sections::{
    HbcSectionBoundaries, compute_section_boundaries, compute_section_boundaries_with_spec,
};
use crate::binary::tables::{
    OverflowStringTableEntry, PairTableEntry, ShapeTableEntry, SmallStringTableEntry,
    StringKindEntry, parse_overflow_string_table_entries, parse_pair_table_entries,
    parse_shape_table_entries, parse_small_string_table_entries, parse_string_kind_entries,
    parse_u32_array,
};
use crate::spec::ContainerSpec;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed Hermes container with typed top-level tables and function metadata.
pub struct HbcContainer {
    pub header: HbcVersionedFileHeader,
    pub function_headers: Vec<FunctionHeader>,
    pub function_infos: Vec<FunctionInfo>,
    pub section_boundaries: HbcSectionBoundaries,
    pub string_kind_entries: Vec<StringKindEntry>,
    pub identifier_hashes: Vec<u32>,
    pub small_string_table_entries: Vec<SmallStringTableEntry>,
    pub overflow_string_table_entries: Vec<OverflowStringTableEntry>,
    pub string_storage: Vec<u8>,
    pub literal_value_buffer: Vec<u8>,
    pub object_key_buffer: Vec<u8>,
    pub object_value_buffer: Vec<u8>,
    pub object_shape_table: Vec<ShapeTableEntry>,
    pub big_int_entries: Vec<PairTableEntry>,
    pub big_int_storage: Vec<u8>,
    pub reg_exp_entries: Vec<PairTableEntry>,
    pub reg_exp_storage: Vec<u8>,
    pub cjs_module_entries: Vec<PairTableEntry>,
    pub function_source_entries: Vec<PairTableEntry>,
    function_bodies: Vec<FunctionBody>,
}

/// Parses a Hermes container using Mercury's built-in layout rules.
pub fn parse_hbc_container(bytes: &[u8]) -> Result<HbcContainer, HbcParseError> {
    parse_hbc_container_impl(bytes, None)
}

/// Parses a Hermes container using an extracted versioned [`ContainerSpec`].
pub fn parse_hbc_container_with_spec(
    bytes: &[u8],
    container_spec: &ContainerSpec,
) -> Result<HbcContainer, HbcParseError> {
    parse_hbc_container_impl(bytes, Some(container_spec))
}

fn parse_hbc_container_impl(
    bytes: &[u8],
    container_spec: Option<&ContainerSpec>,
) -> Result<HbcContainer, HbcParseError> {
    if bytes.len() < FILE_HEADER_SIZE {
        return Err(HbcParseError::InputTooShort {
            expected: FILE_HEADER_SIZE,
            actual: bytes.len(),
        });
    }

    let header = parse_file_header(bytes)?;
    let declared_file_length = header.file_length as usize;
    if declared_file_length > bytes.len() {
        return Err(HbcParseError::FileLengthOutOfRange {
            declared: declared_file_length,
            actual: bytes.len(),
        });
    }

    let function_headers_start = FILE_HEADER_SIZE;
    let function_header_size = small_function_header_size(header.version);
    let function_headers_len = (header.function_count as usize)
        .checked_mul(function_header_size)
        .ok_or(HbcParseError::FunctionHeaderTableOutOfRange)?;
    let function_headers_end = function_headers_start
        .checked_add(function_headers_len)
        .ok_or(HbcParseError::FunctionHeaderTableOutOfRange)?;
    if function_headers_end > declared_file_length {
        return Err(HbcParseError::FunctionHeaderTableOutOfRange);
    }

    let mut function_headers = Vec::with_capacity(header.function_count as usize);
    let mut cursor = function_headers_start;
    for _ in 0..header.function_count {
        let end = cursor
            .checked_add(function_header_size)
            .ok_or(HbcParseError::FunctionHeaderTableOutOfRange)?;
        let header_bytes = bytes
            .get(cursor..end)
            .ok_or(HbcParseError::FunctionHeaderTableOutOfRange)?;
        function_headers.push(parse_small_function_header(header_bytes, header.version));
        cursor = end;
    }
    let declared_bytes =
        bytes
            .get(..declared_file_length)
            .ok_or(HbcParseError::FileLengthOutOfRange {
                declared: declared_file_length,
                actual: bytes.len(),
            })?;
    resolve_overflowed_function_headers(declared_bytes, &mut function_headers, header.version)?;

    let section_boundaries = if let Some(spec) = container_spec {
        compute_section_boundaries_with_spec(&header, spec)?
    } else {
        compute_section_boundaries(&header)?
    };
    if section_boundaries.function_bodies_start > declared_file_length {
        return Err(HbcParseError::SectionOutOfRange);
    }

    let string_kind_entries =
        parse_string_kind_entries(bytes, section_boundaries.string_kinds.clone())?;
    let identifier_hashes = parse_u32_array(bytes, section_boundaries.identifier_hashes.clone())?;
    let small_string_table_entries =
        parse_small_string_table_entries(bytes, section_boundaries.small_string_table.clone())?;
    let overflow_string_table_entries = parse_overflow_string_table_entries(
        bytes,
        section_boundaries.overflow_string_table.clone(),
    )?;
    let string_storage = copy_section(bytes, section_boundaries.string_storage.clone())?;
    let literal_value_buffer =
        copy_section(bytes, section_boundaries.literal_value_buffer.clone())?;
    let object_key_buffer = copy_section(bytes, section_boundaries.obj_key_buffer.clone())?;
    let object_value_buffer = copy_section(bytes, section_boundaries.obj_value_buffer.clone())?;
    let object_shape_table =
        parse_shape_table_entries(bytes, section_boundaries.object_shape_table.clone())?;
    let big_int_entries =
        parse_pair_table_entries(bytes, section_boundaries.big_int_table.clone())?;
    let big_int_storage = copy_section(bytes, section_boundaries.big_int_storage.clone())?;
    let reg_exp_entries =
        parse_pair_table_entries(bytes, section_boundaries.reg_exp_table.clone())?;
    let reg_exp_storage = copy_section(bytes, section_boundaries.reg_exp_storage.clone())?;
    let cjs_module_entries =
        parse_pair_table_entries(bytes, section_boundaries.cjs_module_table.clone())?;
    let function_source_entries =
        parse_pair_table_entries(bytes, section_boundaries.function_source_table.clone())?;
    let function_bodies = compute_function_bodies(&function_headers, declared_bytes.len())?;
    let function_infos = parse_function_infos(&function_headers, declared_bytes, header.version)?;

    Ok(HbcContainer {
        header,
        function_headers,
        function_infos,
        section_boundaries,
        string_kind_entries,
        identifier_hashes,
        small_string_table_entries,
        overflow_string_table_entries,
        string_storage,
        literal_value_buffer,
        object_key_buffer,
        object_value_buffer,
        object_shape_table,
        big_int_entries,
        big_int_storage,
        reg_exp_entries,
        reg_exp_storage,
        cjs_module_entries,
        function_source_entries,
        function_bodies,
    })
}

fn copy_section(bytes: &[u8], range: Range<usize>) -> Result<Vec<u8>, HbcParseError> {
    bytes
        .get(range)
        .map(<[u8]>::to_vec)
        .ok_or(HbcParseError::SectionOutOfRange)
}

impl HbcContainer {
    /// Returns parsed metadata for one function body.
    pub fn function_body(&self, function_index: usize) -> Option<&FunctionBody> {
        self.function_bodies.get(function_index)
    }

    /// Returns the raw byte slice for one function body from the original file bytes.
    pub fn function_body_bytes<'a>(
        &self,
        bytes: &'a [u8],
        function_index: usize,
    ) -> Option<&'a [u8]> {
        let body = self.function_body(function_index)?;
        bytes.get(body.byte_range.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::decode::{
        DecodedOperand, decode_function_instructions, decode_raw_function,
    };
    use crate::binary::header::HERMES_MAGIC;
    use crate::binary::tables::StringKind;
    use crate::binary::{
        DecodedInstruction, ExceptionHandlerEntry, MinimalFunction, MinimalModule,
        build_minimal_module, write_file_header, write_pair_table_entries,
        write_small_function_header_for_version,
    };
    use crate::ir::RawOperand;
    use crate::spec::HermesSpec;
    use sha1::{Digest, Sha1};
    use std::fs;
    use std::path::PathBuf;

    fn fixture_bytes(name: &str) -> Vec<u8> {
        let path = PathBuf::from(
            std::env::var_os("HERMES_DEC_ROOT")
                .expect("set HERMES_DEC_ROOT to a hermes-dec checkout"),
        )
        .join("tests")
        .join(name);
        fs::read(&path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
    }

    fn synthetic_body() -> Vec<DecodedInstruction> {
        vec![
            DecodedInstruction {
                offset: 0,
                opcode: 113,
                name: "LoadConstUndefined".into(),
                operands: vec![DecodedOperand::U8(0)],
                size: 2,
            },
            DecodedInstruction {
                offset: 2,
                opcode: 86,
                name: "Ret".into(),
                operands: vec![DecodedOperand::U8(0)],
                size: 2,
            },
        ]
    }

    fn synthetic_scale_module(function_count: usize) -> MinimalModule {
        let functions = (0..function_count)
            .map(|index| MinimalFunction {
                trailing_tables: Vec::new(),
                name: format!("f{index}"),
                param_count: 128,
                frame_size: 129,
                environment_size: (index % 2) as u32,
                prohibit_invoke: 2,
                strict_mode: index % 5 == 0,
                exception_handlers: if index % 3 == 0 {
                    vec![ExceptionHandlerEntry {
                        start: 0,
                        end: 2,
                        target: 2,
                    }]
                } else {
                    Vec::new()
                },
                instructions: synthetic_body(),
            })
            .collect();

        MinimalModule {
            version: 96,
            global_code_index: 0,
            strings: (0..24)
                .map(|index| format!("{}{index}", "x".repeat(300)).into())
                .collect(),
            string_kinds: Vec::new(),
            literal_value_buffer: vec![0xA5; 257],
            object_key_buffer: vec![0x5A; 129],
            object_value_buffer: vec![0x33; 67],
            object_shape_table: Vec::new(),
            reg_exps: (0..16).map(|index| vec![index as u8; index + 1]).collect(),
            num_string_switch_imms: 0,
            functions,
        }
    }

    fn synthetic_small_module(function_count: usize) -> MinimalModule {
        MinimalModule {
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
            functions: (0..function_count)
                .map(|index| MinimalFunction {
                    trailing_tables: Vec::new(),
                    name: format!("small{index}"),
                    param_count: 1,
                    frame_size: 3,
                    environment_size: 0,
                    prohibit_invoke: 2,
                    strict_mode: false,
                    exception_handlers: Vec::new(),
                    instructions: synthetic_body(),
                })
                .collect(),
        }
    }

    fn refresh_footer(bytes: &mut [u8]) {
        const FOOTER_SIZE: usize = 20;
        let footer_start = bytes.len() - FOOTER_SIZE;
        let (body, footer) = bytes.split_at_mut(footer_start);
        let digest = Sha1::digest(body);
        footer.copy_from_slice(&digest);
    }

    fn insert_pair_tables(
        bytes: &[u8],
        cjs_entries: &[PairTableEntry],
        function_source_entries: &[PairTableEntry],
    ) -> Vec<u8> {
        let spec = load_generated_spec("hbc96.json");
        let parsed = parse_hbc_container_with_spec(bytes, &spec.container)
            .expect("base synthetic container should parse");
        let insertion = [
            write_pair_table_entries(cjs_entries),
            write_pair_table_entries(function_source_entries),
        ]
        .concat();
        let insertion_len = insertion.len();
        let insertion_point = parsed.section_boundaries.function_bodies_start;

        let mut edited = bytes.to_vec();
        edited.splice(insertion_point..insertion_point, insertion);

        for (index, original_header) in parsed.function_headers.iter().enumerate() {
            assert!(!original_header.overflowed_from_small_header);
            assert!(original_header.info_offset == 0);
            let mut shifted_header = original_header.clone();
            shifted_header.offset += insertion_len as u32;
            let header_start = FILE_HEADER_SIZE + index * small_function_header_size(96);
            let encoded = write_small_function_header_for_version(&shifted_header, 96);
            edited[header_start..header_start + encoded.len()].copy_from_slice(&encoded);
        }

        let mut header = parsed.header.clone();
        header.cjs_module_count = cjs_entries.len() as u32;
        header.function_source_count = function_source_entries.len() as u32;
        header.file_length = edited.len() as u32;
        header.debug_info_offset += insertion_len as u32;
        edited[..FILE_HEADER_SIZE].copy_from_slice(&write_file_header(&header));
        refresh_footer(&mut edited);
        edited
    }

    #[test]
    #[ignore = "requires HERMES_DEC_ROOT pointing to a hermes-dec checkout"]
    fn parses_sample_hbc_header_and_function_headers() {
        let bytes = fixture_bytes("sample.hbc");
        let spec = load_generated_spec("hbc94.json");
        let parsed = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect("sample.hbc should parse");

        assert_eq!(parsed.header.magic, HERMES_MAGIC);
        assert_eq!(parsed.header.version, 94);
        assert_eq!(parsed.header.file_length, 2256);
        assert_eq!(parsed.header.function_count, 8);
        assert_eq!(parsed.header.string_kind_count, 2);
        assert_eq!(parsed.header.identifier_count, 17);
        assert_eq!(parsed.header.string_count, 34);
        assert_eq!(parsed.header.string_storage_size, 238);
        assert_eq!(parsed.header.reg_exp_count, 1);
        assert_eq!(parsed.header.reg_exp_storage_size, 66);
        assert_eq!(parsed.header.function_source_count, 2);
        assert_eq!(parsed.header.debug_info_offset, 1592);
        assert!(!parsed.header.options.static_builtins);
        assert!(!parsed.header.options.cjs_modules_statically_resolved);
        assert!(parsed.header.options.has_async);

        assert_eq!(parsed.section_boundaries.file_header, 0..128);
        assert_eq!(parsed.section_boundaries.function_headers, 128..256);
        assert_eq!(parsed.section_boundaries.string_kinds, 256..264);
        assert_eq!(parsed.section_boundaries.identifier_hashes, 264..332);
        assert_eq!(parsed.section_boundaries.small_string_table, 332..468);
        assert_eq!(parsed.section_boundaries.string_storage, 468..706);
        assert_eq!(parsed.section_boundaries.reg_exp_table, 708..716);
        assert_eq!(parsed.section_boundaries.reg_exp_storage, 716..782);
        assert_eq!(parsed.section_boundaries.function_source_table, 784..800);
        assert_eq!(parsed.section_boundaries.function_bodies_start, 800);

        assert_eq!(parsed.function_headers.len(), 8);
        assert_eq!(parsed.function_infos.len(), 8);
        assert_eq!(parsed.string_kind_entries.len(), 2);
        assert_eq!(parsed.string_kind_entries[0].kind, StringKind::String);
        assert_eq!(parsed.string_kind_entries[0].count, 17);
        assert_eq!(parsed.string_kind_entries[1].kind, StringKind::Identifier);
        assert_eq!(parsed.string_kind_entries[1].count, 17);
        assert_eq!(parsed.identifier_hashes.len(), 17);
        assert_eq!(parsed.small_string_table_entries.len(), 34);
        assert_eq!(parsed.overflow_string_table_entries.len(), 0);
        assert_eq!(parsed.string_storage.len(), 238);
        assert_eq!(parsed.cjs_module_entries.len(), 0);
        assert_eq!(
            parsed.function_source_entries,
            vec![
                PairTableEntry {
                    first: 3,
                    second: 0
                },
                PairTableEntry {
                    first: 5,
                    second: 0
                },
            ]
        );
        assert!(parsed.function_infos[0].debug_offsets.is_some());
        assert!(parsed.function_infos[0].large_header_range.is_none());
        assert_eq!(parsed.function_infos[0].exception_handlers.len(), 0);
        assert_eq!(parsed.function_body(0).unwrap().byte_range, 0x320..0x40b);

        let f0 = &parsed.function_headers[0];
        assert_eq!(f0.offset, 0x320);
        assert_eq!(f0.param_count, 1);
        assert_eq!(f0.bytecode_size_in_bytes, 235);
        assert!(f0.flags.has_debug_info);

        let f1 = &parsed.function_headers[1];
        assert_eq!(f1.offset, 0x40b);
        assert_eq!(f1.param_count, 2);
        assert_eq!(f1.bytecode_size_in_bytes, 30);

        let f3 = &parsed.function_headers[3];
        assert_eq!(f3.offset, 0x432);
        assert_eq!(f3.param_count, 2);
        assert_eq!(f3.bytecode_size_in_bytes, 124);

        let f7 = &parsed.function_headers[7];
        assert_eq!(f7.offset, 0x5a0);
        assert_eq!(f7.param_count, 1);
        assert_eq!(f7.bytecode_size_in_bytes, 37);
    }

    #[test]
    #[ignore = "requires HERMES_DEC_ROOT pointing to a hermes-dec checkout"]
    fn decodes_opening_instructions_of_sample_global_function() {
        let bytes = fixture_bytes("sample.hbc");
        let spec = load_generated_spec("hbc94.json");
        let parsed = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect("sample.hbc should parse");
        let body = parsed
            .function_body_bytes(&bytes, 0)
            .expect("global function body should exist");
        let decoded =
            decode_function_instructions(body, &spec.bytecode).expect("instructions should decode");

        assert!(decoded.len() >= 6);
        assert_eq!(decoded[0].offset, 0);
        assert_eq!(decoded[0].name, "DeclareGlobalVar");
        assert_eq!(decoded[0].operands, vec![DecodedOperand::U32(17)]);

        assert_eq!(decoded[1].offset, 5);
        assert_eq!(decoded[1].name, "DeclareGlobalVar");
        assert_eq!(decoded[1].operands, vec![DecodedOperand::U32(19)]);

        assert_eq!(decoded[2].offset, 10);
        assert_eq!(decoded[2].name, "DeclareGlobalVar");
        assert_eq!(decoded[2].operands, vec![DecodedOperand::U32(25)]);

        assert_eq!(decoded[3].offset, 15);
        assert_eq!(decoded[3].name, "CreateEnvironment");
        assert_eq!(decoded[3].operands, vec![DecodedOperand::U8(1)]);

        assert_eq!(decoded[4].offset, 17);
        assert_eq!(decoded[4].name, "CreateAsyncClosure");
        assert_eq!(
            decoded[4].operands,
            vec![
                DecodedOperand::U8(2),
                DecodedOperand::U8(1),
                DecodedOperand::U16(1),
            ]
        );

        assert_eq!(decoded[5].offset, 22);
        assert_eq!(decoded[5].name, "GetGlobalObject");
        assert_eq!(decoded[5].operands, vec![DecodedOperand::U8(0)]);
    }

    #[test]
    #[ignore = "requires HERMES_DEC_ROOT pointing to a hermes-dec checkout"]
    fn decodes_sample_global_function_into_raw_ir() {
        let bytes = fixture_bytes("sample.hbc");
        let spec = load_generated_spec("hbc94.json");
        let parsed = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect("sample.hbc should parse");
        let raw = decode_raw_function(&parsed, &bytes, 0, &spec.bytecode)
            .expect("raw function should decode");

        assert_eq!(raw.function_index, 0);
        assert_eq!(raw.offset, 0x320);
        assert_eq!(raw.bytecode_size_in_bytes, 235);
        assert_eq!(raw.param_count, 1);
        assert_eq!(raw.frame_size, 16);
        assert_eq!(raw.highest_read_cache_index, 9);
        assert_eq!(raw.highest_write_cache_index, 5);
        assert!(raw.flags.has_debug_info);
        assert_eq!(raw.instructions[0].name, "DeclareGlobalVar");
        assert_eq!(raw.instructions[0].operands, vec![RawOperand::U32(17)]);
        assert_eq!(raw.instructions[3].name, "CreateEnvironment");
        assert_eq!(raw.instructions[3].operands, vec![RawOperand::U8(1)]);
    }

    #[test]
    fn rejects_invalid_magic() {
        let bytes = vec![0; FILE_HEADER_SIZE];
        let err = parse_hbc_container(&bytes).expect_err("magic check should fail");
        assert!(matches!(err, HbcParseError::InvalidMagic { .. }));
    }

    #[test]
    fn rejects_out_of_range_function_header_table_without_panicking() {
        let spec = load_generated_spec("hbc96.json");
        let module = synthetic_small_module(1);
        let mut bytes = build_minimal_module(&module, &spec.bytecode)
            .expect("small synthetic container should build");
        bytes[40..44].copy_from_slice(&u32::MAX.to_le_bytes());

        let err = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect_err("oversized function header table should fail");
        assert!(matches!(err, HbcParseError::FunctionHeaderTableOutOfRange));
    }

    fn overwrite_small_header(bytes: &mut [u8], index: usize, header: &FunctionHeader) {
        let header_start = FILE_HEADER_SIZE + index * small_function_header_size(96);
        let encoded = write_small_function_header_for_version(header, 96);
        bytes[header_start..header_start + encoded.len()].copy_from_slice(&encoded);
    }

    #[test]
    fn parses_synthetic_large_container_with_mass_overflowed_functions() {
        const FUNCTION_COUNT: usize = 4096;

        let spec = load_generated_spec("hbc96.json");
        let module = synthetic_scale_module(FUNCTION_COUNT);
        let bytes = build_minimal_module(&module, &spec.bytecode)
            .expect("synthetic large container should build");
        let parsed = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect("synthetic large container should parse");

        assert_eq!(parsed.header.version, 96);
        assert_eq!(parsed.header.file_length as usize, bytes.len());
        assert_eq!(parsed.header.function_count as usize, FUNCTION_COUNT);
        assert_eq!(parsed.function_headers.len(), FUNCTION_COUNT);
        assert_eq!(parsed.function_infos.len(), FUNCTION_COUNT);
        assert_eq!(parsed.header.overflow_string_count, 24);
        assert_eq!(parsed.overflow_string_table_entries.len(), 24);
        assert_eq!(parsed.header.reg_exp_count, 16);
        assert_eq!(parsed.reg_exp_entries.len(), 16);
        assert_eq!(parsed.literal_value_buffer, vec![0xA5; 257]);
        assert_eq!(parsed.object_key_buffer, vec![0x5A; 129]);
        assert_eq!(parsed.object_value_buffer, vec![0x33; 67]);
        assert!(
            parsed
                .function_infos
                .iter()
                .filter_map(|info| info.large_header_range.as_ref())
                .any(|range| range.start > u16::MAX as usize),
            "the fixture must exercise high bits in overflowed-header offsets"
        );

        let expected_handlers = vec![ExceptionHandlerEntry {
            start: 0,
            end: 2,
            target: 2,
        }];
        for (index, (header, info)) in parsed
            .function_headers
            .iter()
            .zip(parsed.function_infos.iter())
            .enumerate()
        {
            assert!(header.overflowed_from_small_header);
            assert!(!header.flags.overflowed);
            assert_eq!(header.param_count, 128);
            assert_eq!(header.frame_size, 129);
            assert_eq!(header.environment_size, (index % 2) as u32);
            assert_eq!(header.flags.strict_mode, index % 5 == 0);
            assert!(info.large_header_range.is_some());
            assert_eq!(
                header.flags.has_exception_handler,
                !info.exception_handlers.is_empty()
            );
            assert_eq!(header.flags.has_debug_info, info.debug_offsets.is_some());
            if index % 3 == 0 {
                assert_eq!(info.exception_handlers, expected_handlers);
            } else {
                assert!(info.exception_handlers.is_empty());
            }

            let body = parsed
                .function_body(index)
                .expect("synthetic function body should resolve");
            assert_eq!(body.byte_range.start, header.offset as usize);
            assert_eq!(
                body.byte_range.len(),
                header.bytecode_size_in_bytes as usize
            );
            assert!(body.byte_range.end <= bytes.len());
        }
    }

    #[test]
    fn parses_synthetic_cjs_and_function_source_tables_before_function_bodies() {
        let spec = load_generated_spec("hbc96.json");
        let module = synthetic_small_module(8);
        let base_bytes = build_minimal_module(&module, &spec.bytecode)
            .expect("small synthetic container should build");
        let base = parse_hbc_container_with_spec(&base_bytes, &spec.container)
            .expect("small synthetic container should parse");
        assert!(base.cjs_module_entries.is_empty());
        assert!(base.function_source_entries.is_empty());

        let cjs_entries = vec![
            PairTableEntry {
                first: 11,
                second: 22,
            },
            PairTableEntry {
                first: 33,
                second: 44,
            },
        ];
        let function_source_entries = vec![PairTableEntry {
            first: 55,
            second: 66,
        }];
        let insertion_len = (cjs_entries.len() + function_source_entries.len()) * 8;
        let edited = insert_pair_tables(&base_bytes, &cjs_entries, &function_source_entries);
        let parsed = parse_hbc_container_with_spec(&edited, &spec.container)
            .expect("container with inserted pair tables should parse");

        assert_eq!(parsed.header.file_length as usize, edited.len());
        assert_eq!(parsed.cjs_module_entries, cjs_entries);
        assert_eq!(parsed.function_source_entries, function_source_entries);
        assert_eq!(
            parsed.section_boundaries.function_bodies_start,
            base.section_boundaries.function_bodies_start + insertion_len
        );
        assert_eq!(
            parsed.header.debug_info_offset,
            base.header.debug_info_offset + insertion_len as u32
        );
        for (index, header) in parsed.function_headers.iter().enumerate() {
            assert_eq!(
                header.offset,
                base.function_headers[index].offset + insertion_len as u32
            );
            let body = parsed
                .function_body(index)
                .expect("shifted function body should resolve");
            assert_eq!(body.byte_range.start, header.offset as usize);
            assert_eq!(body.byte_range.len(), 4);
            assert_eq!(
                &edited[body.byte_range.clone()],
                &base_bytes[base.function_body(index).unwrap().byte_range.clone()]
            );
        }
    }

    #[test]
    fn permits_deduplicated_function_bodies_but_rejects_partial_overlaps() {
        let spec = load_generated_spec("hbc96.json");
        let module = synthetic_small_module(2);
        let bytes = build_minimal_module(&module, &spec.bytecode)
            .expect("small synthetic container should build");
        let parsed = parse_hbc_container_with_spec(&bytes, &spec.container)
            .expect("small synthetic container should parse");

        let mut deduplicated = bytes.clone();
        let mut duplicate_header = parsed.function_headers[1].clone();
        duplicate_header.offset = parsed.function_headers[0].offset;
        duplicate_header.bytecode_size_in_bytes = parsed.function_headers[0].bytecode_size_in_bytes;
        overwrite_small_header(&mut deduplicated, 1, &duplicate_header);
        parse_hbc_container_with_spec(&deduplicated, &spec.container)
            .expect("identical deduplicated function bodies should parse");

        let mut partially_overlapping = bytes;
        let mut overlapping_header = duplicate_header;
        overlapping_header.bytecode_size_in_bytes += 1;
        overwrite_small_header(&mut partially_overlapping, 1, &overlapping_header);
        assert!(matches!(
            parse_hbc_container_with_spec(&partially_overlapping, &spec.container),
            Err(HbcParseError::FunctionBodyOutOfRange)
        ));
    }

    fn load_generated_spec(name: &str) -> HermesSpec {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("spec/generated")
            .join(name);
        let body = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        serde_json::from_str(&body)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
    }
}
