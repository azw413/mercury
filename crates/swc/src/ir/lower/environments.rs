//! Closure and lexical environment lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_create_environment(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "CreateEnvironment" {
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
    Ok(Some(SemanticOp::CreateEnvironment { dst }))
}
pub(super) fn lower_get_environment(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetEnvironment" {
        return Ok(None);
    }
    if raw.operands.len() != 2 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let level = raw_u32(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::GetEnvironment { dst, level }))
}
pub(super) fn lower_load_from_environment(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "LoadFromEnvironment" | "LoadFromEnvironmentL"
    ) || raw.operands.len() != 3
        || operand_specs.len() != 3
    {
        return Ok(None);
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let environment =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let slot = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::LoadFromEnvironment {
        dst,
        environment,
        slot,
    }))
}
pub(super) fn lower_closure(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "CreateClosure" | "CreateClosureLongIndex" => ClosureKind::Normal,
        "CreateGeneratorClosure" | "CreateGeneratorClosureLongIndex" => ClosureKind::Generator,
        "CreateAsyncClosure" | "CreateAsyncClosureLongIndex" => ClosureKind::Async,
        _ => return Ok(None),
    };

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

    Ok(Some(SemanticOp::CreateClosure {
        kind,
        dst,
        environment,
        function,
    }))
}
pub(super) fn lower_store_to_environment(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(
        raw.name.as_str(),
        "StoreToEnvironment" | "StoreNPToEnvironment" | "StoreToEnvironmentL"
    ) || raw.operands.len() != 3
        || operand_specs.len() != 3
    {
        return Ok(None);
    }

    let environment =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let slot = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::StoreToEnvironment {
        environment,
        value,
        slot,
    }))
}

pub(super) fn lower_environment_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_create_environment(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_get_environment(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_load_from_environment(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_closure(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_store_to_environment(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
