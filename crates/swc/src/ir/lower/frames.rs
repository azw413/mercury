//! Argument, enumeration, iterator, and generator-frame lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_create_generator(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "CreateGenerator" | "CreateGeneratorLongIndex"
    ) {
        return Ok(None);
    }
    if raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let environment =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let function = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::CreateGenerator {
        dst,
        environment,
        function,
    }))
}
pub(super) fn lower_create_this(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "CreateThis" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let callee =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let new_target = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    Ok(Some(SemanticOp::CreateThis {
        dst,
        callee,
        new_target,
    }))
}
pub(super) fn lower_get_arguments_length(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetArgumentsLength" || raw.operands.len() != 2 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let arguments =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::GetArgumentsLength { dst, arguments }))
}
pub(super) fn lower_get_arguments_prop_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetArgumentsPropByVal" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let arguments =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    Ok(Some(SemanticOp::GetArgumentsPropByValue {
        dst,
        arguments,
        key,
    }))
}
pub(super) fn lower_get_pname_list(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetPNameList" || raw.operands.len() != 4 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::GetPNameList {
        dst: lower_register(&raw.operands[0]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        iterator: lower_register(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        base: lower_register(&raw.operands[2]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        index: lower_register(&raw.operands[3]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
    }))
}
pub(super) fn lower_get_next_pname(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetNextPName" || raw.operands.len() != 5 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::GetNextPName {
        dst: lower_register(&raw.operands[0]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        iterator: lower_register(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        base: lower_register(&raw.operands[2]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        index: lower_register(&raw.operands[3]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        size: lower_register(&raw.operands[4]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
    }))
}
pub(super) fn lower_iterator_close(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "IteratorClose" || raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Ok(None);
    }
    let iterator =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    Ok(Some(SemanticOp::IteratorClose { iterator, value }))
}
pub(super) fn lower_iterator_begin(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "IteratorBegin" || raw.operands.len() != 2 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let source =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::IteratorBegin { dst, source }))
}
pub(super) fn lower_iterator_next(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "IteratorNext" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let iterator =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let source = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    Ok(Some(SemanticOp::IteratorNext {
        dst,
        iterator,
        source,
    }))
}
pub(super) fn lower_reify_arguments(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "ReifyArguments" {
        return Ok(None);
    }
    let dst =
        lower_register(
            raw.operands
                .first()
                .ok_or_else(|| LoweringError::InvalidOperandShape {
                    name: raw.name.clone(),
                })?,
        )
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::ReifyArguments { dst }))
}
pub(super) fn lower_resume_generator(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "ResumeGenerator" || raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    Ok(Some(SemanticOp::ResumeGenerator { dst, value }))
}
pub(super) fn lower_save_generator(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "SaveGenerator" || raw.operands.len() != 1 || operand_specs.len() != 1 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::SaveGenerator {
        value: lower_typed_value(&raw.operands[0], &operand_specs[0]),
    }))
}
pub(super) fn lower_start_generator(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "StartGenerator" {
        return Ok(None);
    }
    Ok(Some(SemanticOp::StartGenerator))
}
pub(super) fn lower_complete_generator(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "CompleteGenerator" {
        return Ok(None);
    }
    Ok(Some(SemanticOp::CompleteGenerator))
}

pub(super) fn lower_frame_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_create_generator(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_create_this(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_complete_generator(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_arguments_length(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_arguments_prop_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_next_pname(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_pname_list(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_iterator_begin(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_iterator_close(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_iterator_next(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_reify_arguments(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_resume_generator(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_save_generator(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_start_generator(raw)? {
        return Ok(Some(op));
    }
    Ok(None)
}
