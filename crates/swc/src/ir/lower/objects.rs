//! Object and array construction lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_new_object(raw: &RawInstruction) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "NewObject" {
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
    Ok(Some(SemanticOp::NewObject { dst }))
}
pub(super) fn lower_new_array(raw: &RawInstruction) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "NewArray" {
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
    Ok(Some(SemanticOp::NewArray { dst }))
}
pub(super) fn lower_new_object_with_buffer(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "NewObjectWithBuffer" | "NewObjectWithBufferLong"
    ) {
        return Ok(None);
    }
    if raw.operands.len() != 5 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::NewObjectWithBuffer {
        dst,
        preallocation_size: raw_u32(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        static_count: raw_u32(&raw.operands[2]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        key_buffer_offset: raw_u32(&raw.operands[3]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        value_buffer_offset: raw_u32(&raw.operands[4]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
    }))
}
pub(super) fn lower_new_array_with_buffer(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "NewArrayWithBuffer" | "NewArrayWithBufferLong"
    ) {
        return Ok(None);
    }
    if raw.operands.len() != 4 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::NewArrayWithBuffer {
        dst,
        min_size: raw_u32(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
        max_size: raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
        buffer_index: raw_u32(&raw.operands[3]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
    }))
}
pub(super) fn lower_new_object_with_parent(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "NewObjectWithParent" || raw.operands.len() != 2 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let parent =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::NewObjectWithParent { dst, parent }))
}

pub(super) fn lower_object_instruction(
    raw: &RawInstruction,
    _operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_new_object(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_new_array(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_new_object_with_buffer(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_new_array_with_buffer(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_new_object_with_parent(raw)? {
        return Ok(Some(op));
    }
    Ok(None)
}
