use crate::binary::functions::FunctionHeader;
use crate::binary::parse::HbcContainer;
use crate::binary::sections::align_up_checked;
use crate::ir::{
    RawExceptionHandler, RawFunction, RawFunctionFlags, RawInstruction, RawModule, RawOperand,
    RawSectionBoundaries, RawStringSwitchCase, RawStringSwitchTable, RawSwitchTable,
};
use crate::spec::BytecodeSpec;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq)]
/// One decoded instruction in a concrete Hermes bytecode version.
pub struct DecodedInstruction {
    pub offset: u32,
    pub opcode: u16,
    pub name: String,
    pub operands: Vec<DecodedOperand>,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq)]
/// Typed operand value produced by instruction decoding.
pub enum DecodedOperand {
    U8(u8),
    U16(u16),
    U32(u32),
    I8(i8),
    I32(i32),
    F64(f64),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
/// Error returned when decoding Hermes function bodies.
pub enum HbcDecodeError {
    #[error("bytecode spec does not define opcode {opcode}")]
    UnknownOpcode { opcode: u8 },
    #[error("instruction operand kind {kind} is not supported yet")]
    UnsupportedOperandKind { kind: String },
    #[error("instruction extends past the end of the function body")]
    TruncatedInstruction,
    #[error("malformed SwitchImm instruction at offset {offset}")]
    MalformedSwitch { offset: u32 },
    #[error("jump table for SwitchImm at offset {offset} extends past the container")]
    SwitchTableOutOfRange { offset: u32 },
    #[error("malformed StringSwitchImm instruction at offset {offset}")]
    MalformedStringSwitch { offset: u32 },
    #[error("case table for StringSwitchImm at offset {offset} extends past the container")]
    StringSwitchTableOutOfRange { offset: u32 },
}

/// Decodes a raw function-body byte slice into concrete instructions.
pub fn decode_function_instructions(
    body_bytes: &[u8],
    bytecode_spec: &BytecodeSpec,
) -> Result<Vec<DecodedInstruction>, HbcDecodeError> {
    let mut instructions = Vec::new();
    let mut offset = 0usize;

    while offset < body_bytes.len() {
        let opcode = body_bytes[offset];
        let Some(spec) = bytecode_spec
            .instructions
            .iter()
            .find(|instruction| instruction.opcode == opcode as u16)
        else {
            return Err(HbcDecodeError::UnknownOpcode { opcode });
        };

        let mut cursor = offset + 1;
        let mut operands = Vec::with_capacity(spec.operands.len());
        for operand in &spec.operands {
            let decoded = decode_operand(body_bytes, &mut cursor, &operand.kind)?;
            operands.push(decoded);
        }

        instructions.push(DecodedInstruction {
            offset: offset as u32,
            opcode: opcode as u16,
            name: spec.name.clone(),
            operands,
            size: cursor - offset,
        });
        offset = cursor;
    }

    Ok(instructions)
}

/// Decodes one function from a parsed container into Mercury's raw IR.
pub fn decode_raw_function(
    container: &HbcContainer,
    bytes: &[u8],
    function_index: usize,
    bytecode_spec: &BytecodeSpec,
) -> Result<RawFunction, HbcDecodeError> {
    let body_bytes = container
        .function_body_bytes(bytes, function_index)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let decoded = decode_function_instructions(body_bytes, bytecode_spec)?;
    let header = container
        .function_headers
        .get(function_index)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;

    let switch_tables = decode_switch_tables(bytes, header, &decoded)?;
    let string_switch_tables = decode_string_switch_tables(bytes, header, &decoded)?;
    let exception_handlers = container
        .function_infos
        .get(function_index)
        .ok_or(HbcDecodeError::TruncatedInstruction)?
        .exception_handlers
        .iter()
        .map(|handler| RawExceptionHandler {
            start: handler.start,
            end: handler.end,
            target: handler.target,
        })
        .collect();

    Ok(raw_function_from_decoded(
        function_index,
        header,
        decoded,
        switch_tables,
        string_switch_tables,
        exception_handlers,
    ))
}

/// Decodes every function in a parsed container into Mercury's raw IR.
pub fn decode_raw_module(
    container: &HbcContainer,
    bytes: &[u8],
    bytecode_spec: &BytecodeSpec,
) -> Result<RawModule, HbcDecodeError> {
    let mut functions = Vec::with_capacity(container.function_headers.len());
    for function_index in 0..container.function_headers.len() {
        functions.push(decode_raw_function(
            container,
            bytes,
            function_index,
            bytecode_spec,
        )?);
    }

    Ok(RawModule {
        version: container.header.version,
        function_count: container.header.function_count,
        sections: RawSectionBoundaries {
            function_bodies_start: container.section_boundaries.function_bodies_start,
        },
        functions,
    })
}

fn raw_function_from_decoded(
    function_index: usize,
    header: &FunctionHeader,
    decoded: Vec<DecodedInstruction>,
    switch_tables: Vec<RawSwitchTable>,
    string_switch_tables: Vec<RawStringSwitchTable>,
    exception_handlers: Vec<RawExceptionHandler>,
) -> RawFunction {
    RawFunction {
        function_index,
        offset: header.offset,
        bytecode_size_in_bytes: header.bytecode_size_in_bytes,
        param_count: header.param_count,
        frame_size: header.frame_size,
        environment_size: header.environment_size,
        highest_read_cache_index: header.highest_read_cache_index,
        highest_write_cache_index: header.highest_write_cache_index,
        flags: RawFunctionFlags {
            prohibit_invoke: header.flags.prohibit_invoke,
            strict_mode: header.flags.strict_mode,
            has_exception_handler: header.flags.has_exception_handler,
            has_debug_info: header.flags.has_debug_info,
            overflowed: header.flags.overflowed,
        },
        instructions: decoded
            .into_iter()
            .map(|instruction| RawInstruction {
                offset: instruction.offset,
                opcode: instruction.opcode,
                name: instruction.name,
                size: instruction.size,
                operands: instruction
                    .operands
                    .into_iter()
                    .map(|operand| match operand {
                        DecodedOperand::U8(value) => RawOperand::U8(value),
                        DecodedOperand::U16(value) => RawOperand::U16(value),
                        DecodedOperand::U32(value) => RawOperand::U32(value),
                        DecodedOperand::I8(value) => RawOperand::I8(value),
                        DecodedOperand::I32(value) => RawOperand::I32(value),
                        DecodedOperand::F64(value) => RawOperand::F64(value),
                    })
                    .collect(),
            })
            .collect(),
        switch_tables,
        string_switch_tables,
        exception_handlers,
    }
}

fn decode_switch_tables(
    bytes: &[u8],
    header: &FunctionHeader,
    instructions: &[DecodedInstruction],
) -> Result<Vec<RawSwitchTable>, HbcDecodeError> {
    let mut tables = Vec::new();
    for instruction in instructions
        .iter()
        .filter(|instruction| matches!(instruction.name.as_str(), "SwitchImm" | "UIntSwitchImm"))
    {
        let (
            Some(DecodedOperand::U32(table_offset)),
            Some(DecodedOperand::U32(min_case)),
            Some(DecodedOperand::U32(max_case)),
        ) = (
            instruction.operands.get(1),
            instruction.operands.get(3),
            instruction.operands.get(4),
        )
        else {
            return Err(HbcDecodeError::MalformedSwitch {
                offset: instruction.offset,
            });
        };
        let count = max_case
            .checked_sub(*min_case)
            .and_then(|count| count.checked_add(1))
            .ok_or(HbcDecodeError::MalformedSwitch {
                offset: instruction.offset,
            })?;
        let instruction_start = (header.offset as usize)
            .checked_add(instruction.offset as usize)
            .ok_or(HbcDecodeError::SwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let unaligned_start = instruction_start
            .checked_add(*table_offset as usize)
            .ok_or(HbcDecodeError::SwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let table_start =
            align_up_checked(unaligned_start, 4).ok_or(HbcDecodeError::SwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let table_size = usize::try_from(count)
            .map_err(|_| HbcDecodeError::SwitchTableOutOfRange {
                offset: instruction.offset,
            })?
            .checked_mul(4)
            .ok_or(HbcDecodeError::SwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let table_end =
            table_start
                .checked_add(table_size)
                .ok_or(HbcDecodeError::SwitchTableOutOfRange {
                    offset: instruction.offset,
                })?;
        let table_bytes =
            bytes
                .get(table_start..table_end)
                .ok_or(HbcDecodeError::SwitchTableOutOfRange {
                    offset: instruction.offset,
                })?;
        let (entries, _) = table_bytes.as_chunks::<4>();
        let displacements = entries
            .iter()
            .map(|entry| i32::from_le_bytes(*entry))
            .collect();
        tables.push(RawSwitchTable {
            instruction_offset: instruction.offset,
            min_case: *min_case,
            max_case: *max_case,
            displacements,
        });
    }
    Ok(tables)
}

fn decode_operand(
    body_bytes: &[u8],
    cursor: &mut usize,
    kind: &str,
) -> Result<DecodedOperand, HbcDecodeError> {
    match kind {
        "Reg8" | "UInt8" => {
            let value = *body_bytes
                .get(*cursor)
                .ok_or(HbcDecodeError::TruncatedInstruction)?;
            *cursor += 1;
            Ok(DecodedOperand::U8(value))
        }
        "UInt16" => {
            let value = read_u16_checked(body_bytes, *cursor)?;
            *cursor += 2;
            Ok(DecodedOperand::U16(value))
        }
        "Reg32" | "UInt32" => {
            let value = read_u32_checked(body_bytes, *cursor)?;
            *cursor += 4;
            Ok(DecodedOperand::U32(value))
        }
        "Addr8" => {
            let value = *body_bytes
                .get(*cursor)
                .ok_or(HbcDecodeError::TruncatedInstruction)? as i8;
            *cursor += 1;
            Ok(DecodedOperand::I8(value))
        }
        "Addr32" | "Imm32" => {
            let value = read_i32_checked(body_bytes, *cursor)?;
            *cursor += 4;
            Ok(DecodedOperand::I32(value))
        }
        "Double" => {
            let value = read_f64_checked(body_bytes, *cursor)?;
            *cursor += 8;
            Ok(DecodedOperand::F64(value))
        }
        _ => Err(HbcDecodeError::UnsupportedOperandKind {
            kind: kind.to_owned(),
        }),
    }
}

fn read_u16_checked(bytes: &[u8], offset: usize) -> Result<u16, HbcDecodeError> {
    let end = offset
        .checked_add(2)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let mut buf = [0u8; 2];
    buf.copy_from_slice(slice);
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_checked(bytes: &[u8], offset: usize) -> Result<u32, HbcDecodeError> {
    let end = offset
        .checked_add(4)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Ok(u32::from_le_bytes(buf))
}

fn read_i32_checked(bytes: &[u8], offset: usize) -> Result<i32, HbcDecodeError> {
    let end = offset
        .checked_add(4)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Ok(i32::from_le_bytes(buf))
}

fn read_f64_checked(bytes: &[u8], offset: usize) -> Result<f64, HbcDecodeError> {
    let end = offset
        .checked_add(8)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(HbcDecodeError::TruncatedInstruction)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(f64::from_le_bytes(buf))
}

fn decode_string_switch_tables(
    bytes: &[u8],
    header: &FunctionHeader,
    instructions: &[DecodedInstruction],
) -> Result<Vec<RawStringSwitchTable>, HbcDecodeError> {
    let mut tables = Vec::new();
    for instruction in instructions
        .iter()
        .filter(|instruction| instruction.name == "StringSwitchImm")
    {
        let (
            Some(DecodedOperand::U32(global_index)),
            Some(DecodedOperand::U32(table_offset)),
            Some(DecodedOperand::U32(count)),
        ) = (
            instruction.operands.get(1),
            instruction.operands.get(2),
            instruction.operands.get(4),
        )
        else {
            return Err(HbcDecodeError::MalformedStringSwitch {
                offset: instruction.offset,
            });
        };
        let instruction_start = (header.offset as usize)
            .checked_add(instruction.offset as usize)
            .ok_or(HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        // The offset operand is unaligned; the runtime aligns it to 4.
        let unaligned_start = instruction_start
            .checked_add(*table_offset as usize)
            .ok_or(HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let table_start = align_up_checked(unaligned_start, 4).ok_or(
            HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            },
        )?;
        let table_size = usize::try_from(*count)
            .map_err(|_| HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            })?
            .checked_mul(8)
            .ok_or(HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            })?;
        let table_end = table_start.checked_add(table_size).ok_or(
            HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            },
        )?;
        let table_bytes = bytes.get(table_start..table_end).ok_or(
            HbcDecodeError::StringSwitchTableOutOfRange {
                offset: instruction.offset,
            },
        )?;
        let (entries, _) = table_bytes.as_chunks::<8>();
        let cases = entries
            .iter()
            .map(|entry| RawStringSwitchCase {
                string_id: u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
                displacement: i32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
            })
            .collect();
        tables.push(RawStringSwitchTable {
            instruction_offset: instruction.offset,
            global_index: *global_index,
            cases,
        });
    }
    Ok(tables)
}

/// Serializes `StringSwitchTableCase` entries into their on-disk form:
/// `{ u32 caseLabelStringID, i32 target }` per case.
pub fn write_string_switch_cases(cases: &[RawStringSwitchCase]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(cases.len() * 8);
    for case in cases {
        bytes.extend_from_slice(&case.string_id.to_le_bytes());
        bytes.extend_from_slice(&case.displacement.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::functions::FunctionHeaderFlags;
    use crate::spec::HermesSpec;

    fn hbc96_bytecode_spec() -> BytecodeSpec {
        serde_json::from_str::<HermesSpec>(include_str!("../../spec/generated/hbc96.json"))
            .expect("generated HBC 96 spec should parse")
            .bytecode
    }

    fn header(offset: u32) -> FunctionHeader {
        FunctionHeader {
            offset,
            param_count: 1,
            bytecode_size_in_bytes: 14,
            function_name: 0,
            info_offset: 0,
            frame_size: 10,
            environment_size: 0,
            highest_read_cache_index: 0,
            highest_write_cache_index: 0,
            loop_depth: 0,
            number_reg_count: 0,
            non_ptr_reg_count: 0,
            num_cache_new_object: 0,
            private_name_cache_size: 0,
            flags: FunctionHeaderFlags {
                raw: 0,
                prohibit_invoke: 2,
                strict_mode: false,
                has_exception_handler: false,
                has_debug_info: false,
                overflowed: false,
                kind: 0,
            },
            overflowed_from_small_header: false,
        }
    }

    fn string_switch(
        offset: u32,
        global: u32,
        table_off: u32,
        default: i32,
        count: u32,
    ) -> DecodedInstruction {
        DecodedInstruction {
            offset,
            opcode: 0,
            name: "StringSwitchImm".into(),
            operands: vec![
                DecodedOperand::U8(3),
                DecodedOperand::U32(global),
                DecodedOperand::U32(table_off),
                DecodedOperand::I32(default),
                DecodedOperand::U32(count),
            ],
            size: 14,
        }
    }

    #[test]
    fn rejects_unknown_opcodes_and_truncated_operands() {
        let spec = hbc96_bytecode_spec();
        let unknown_opcode = (0u8..=u8::MAX)
            .find(|opcode| {
                !spec
                    .instructions
                    .iter()
                    .any(|instruction| instruction.opcode == u16::from(*opcode))
            })
            .expect("spec should not occupy every byte value");
        assert_eq!(
            decode_function_instructions(&[unknown_opcode], &spec),
            Err(HbcDecodeError::UnknownOpcode {
                opcode: unknown_opcode
            })
        );

        let multi_operand = spec
            .instructions
            .iter()
            .find(|instruction| instruction.operands.len() >= 2)
            .expect("spec should contain a multi-operand instruction");
        assert_eq!(
            decode_function_instructions(&[multi_operand.opcode as u8, 0], &spec),
            Err(HbcDecodeError::TruncatedInstruction)
        );
    }

    #[test]
    fn rejects_malformed_numeric_switch_tables_without_panicking() {
        let malformed = DecodedInstruction {
            offset: 0,
            opcode: 0,
            name: "SwitchImm".into(),
            operands: vec![
                DecodedOperand::U8(0),
                DecodedOperand::U32(4),
                DecodedOperand::I32(0),
                DecodedOperand::U32(10),
                DecodedOperand::U32(3),
            ],
            size: 18,
        };
        let header = header(100);
        assert_eq!(
            decode_switch_tables(&[0; 128], &header, std::slice::from_ref(&malformed)),
            Err(HbcDecodeError::MalformedSwitch { offset: 0 })
        );

        let out_of_range = DecodedInstruction {
            operands: vec![
                DecodedOperand::U8(0),
                DecodedOperand::U32(u32::MAX),
                DecodedOperand::I32(0),
                DecodedOperand::U32(0),
                DecodedOperand::U32(0),
            ],
            ..malformed
        };
        assert_eq!(
            decode_switch_tables(&[0; 128], &header, &[out_of_range]),
            Err(HbcDecodeError::SwitchTableOutOfRange { offset: 0 })
        );
    }

    #[test]
    fn string_switch_table_cases_write_round_trips() {
        let cases = vec![
            RawStringSwitchCase {
                string_id: 7,
                displacement: -40,
            },
            RawStringSwitchCase {
                string_id: 9,
                displacement: 260,
            },
            RawStringSwitchCase {
                string_id: 0,
                displacement: i32::MIN,
            },
        ];
        let bytes = write_string_switch_cases(&cases);
        assert_eq!(bytes.len(), 24);
        let reparsed = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| RawStringSwitchCase {
                string_id: u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
                displacement: i32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
            })
            .collect::<Vec<_>>();
        assert_eq!(reparsed, cases);
        assert_eq!(write_string_switch_cases(&reparsed), bytes);
    }

    #[test]
    fn decodes_string_switch_table_at_unaligned_offset() {
        // Body at file offset 100; instruction at body offset 0; the 14-byte
        // instruction carries an unaligned table offset of 2, so the runtime
        // aligns the table start to 104.
        let mut bytes = vec![0u8; 100 + 4 + 2 * 8];
        bytes[104..108].copy_from_slice(&7u32.to_le_bytes());
        bytes[108..112].copy_from_slice(&(-4i32).to_le_bytes());
        bytes[112..116].copy_from_slice(&9u32.to_le_bytes());
        bytes[116..120].copy_from_slice(&64i32.to_le_bytes());
        let header = header(100);
        let instructions = vec![string_switch(0, 3, 2, 14, 2)];

        let tables = decode_string_switch_tables(&bytes, &header, &instructions).unwrap();
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].global_index, 3);
        assert_eq!(
            tables[0].cases,
            vec![
                RawStringSwitchCase {
                    string_id: 7,
                    displacement: -4
                },
                RawStringSwitchCase {
                    string_id: 9,
                    displacement: 64
                },
            ]
        );
    }

    #[test]
    fn rejects_string_switch_table_past_the_container() {
        let bytes = vec![0u8; 120];
        let header = header(100);
        let instructions = vec![string_switch(0, 0, 4, 14, 3)];

        assert_eq!(
            decode_string_switch_tables(&bytes, &header, &instructions),
            Err(HbcDecodeError::StringSwitchTableOutOfRange { offset: 0 })
        );
    }
}
