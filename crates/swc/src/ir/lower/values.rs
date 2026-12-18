//! Parameter, immediate, receiver, regex, move, string, and global value lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_get_global_object(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetGlobalObject" {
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
    Ok(Some(SemanticOp::GetGlobalObject { dst }))
}
pub(super) fn lower_get_new_target(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetNewTarget" || raw.operands.len() != 1 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::GetNewTarget { dst }))
}
pub(super) fn lower_load_param(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "LoadParam" || raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let index = raw_u32(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::LoadParam { dst, index }))
}
pub(super) fn lower_load_immediate(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let value = match raw.name.as_str() {
        "LoadConstUndefined" => Immediate::Undefined,
        "LoadConstNull" => Immediate::Null,
        "LoadConstTrue" => Immediate::Bool(true),
        "LoadConstFalse" => Immediate::Bool(false),
        "LoadConstZero" => Immediate::U32(0),
        "LoadConstUInt8" => Immediate::U32(
            raw_u32(
                raw.operands
                    .get(1)
                    .ok_or_else(|| LoweringError::InvalidOperandShape {
                        name: raw.name.clone(),
                    })?,
            )
            .ok_or_else(|| LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            })?,
        ),
        "LoadConstInt" => Immediate::I32(
            raw_i32(
                raw.operands
                    .get(1)
                    .ok_or_else(|| LoweringError::InvalidOperandShape {
                        name: raw.name.clone(),
                    })?,
            )
            .ok_or_else(|| LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            })?,
        ),
        "LoadConstDouble" => Immediate::F64(
            raw_f64(
                raw.operands
                    .get(1)
                    .ok_or_else(|| LoweringError::InvalidOperandShape {
                        name: raw.name.clone(),
                    })?,
            )
            .ok_or_else(|| LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            })?,
        ),
        _ => return Ok(None),
    };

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

    if raw.operands.len() != operand_specs.len() {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    Ok(Some(SemanticOp::LoadImmediate { dst, value }))
}
pub(super) fn lower_create_reg_exp(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "CreateRegExp" || raw.operands.len() != 4 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::CreateRegExp {
        dst,
        pattern_id: raw_u32(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        flags_id: raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
        regexp_id: raw_u32(&raw.operands[3]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
    }))
}
pub(super) fn lower_load_this_ns(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "LoadThisNS" {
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
    Ok(Some(SemanticOp::LoadThisNS { dst }))
}
pub(super) fn lower_move(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(raw.name.as_str(), "Mov" | "MovLong")
        || raw.operands.len() != 2
        || operand_specs.len() != 2
    {
        return Ok(None);
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let src = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    Ok(Some(SemanticOp::Move { dst, src }))
}
pub(super) fn lower_string_load(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "LoadConstString" | "LoadConstStringLongIndex"
    ) {
        return Ok(None);
    }
    if raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let string = raw_u32(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::LoadConstString { dst, string }))
}
pub(super) fn lower_declare_global(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "DeclareGlobalVar" {
        return Ok(None);
    }
    let operand_spec = operand_specs
        .first()
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    if operand_spec.meaning != Some(OperandMeaning::StringId) {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let name = raw_u32(
        raw.operands
            .first()
            .ok_or_else(|| LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            })?,
    )
    .ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::DeclareGlobalVar { name }))
}

pub(super) fn lower_value_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_get_global_object(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_new_target(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_load_param(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_load_immediate(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_create_reg_exp(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_load_this_ns(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_move(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_string_load(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_declare_global(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
