//! Branch, switch, exception-catch, return, and throw lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_branch(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "Jmp" | "JmpLong" => BranchKind::Jump,
        "JmpFalse" | "JmpFalseLong" => BranchKind::JumpFalse,
        "JmpTrue" | "JmpTrueLong" => BranchKind::JumpTrue,
        "JmpUndefined" | "JmpUndefinedLong" => BranchKind::JumpUndefined,
        "JGreater" | "JGreaterLong" | "JGreaterN" | "JGreaterNLong" => BranchKind::Greater,
        "JGreaterEqual" | "JGreaterEqualLong" | "JGreaterEqualN" | "JGreaterEqualNLong" => {
            BranchKind::GreaterEqual
        }
        "JNotGreater" | "JNotGreaterLong" | "JNotGreaterN" | "JNotGreaterNLong" => {
            BranchKind::NotGreater
        }
        "JNotGreaterEqual"
        | "JNotGreaterEqualLong"
        | "JNotGreaterEqualN"
        | "JNotGreaterEqualNLong" => BranchKind::NotGreaterEqual,
        "JLess" | "JLessLong" | "JLessN" | "JLessNLong" => BranchKind::Less,
        "JLessEqual" | "JLessEqualLong" | "JLessEqualN" | "JLessEqualNLong" => {
            BranchKind::LessEqual
        }
        "JNotLess" | "JNotLessLong" | "JNotLessN" | "JNotLessNLong" => BranchKind::NotLess,
        "JNotLessEqual" | "JNotLessEqualLong" | "JNotLessEqualN" | "JNotLessEqualNLong" => {
            BranchKind::NotLessEqual
        }
        "JEqual" | "JEqualLong" => BranchKind::Equal,
        "JNotEqual" | "JNotEqualLong" => BranchKind::NotEqual,
        "JStrictEqual" | "JStrictEqualLong" => BranchKind::StrictEqual,
        "JStrictNotEqual" | "JStrictNotEqualLong" => BranchKind::StrictNotEqual,
        _ => return Ok(None),
    };

    let Some(target) = operand_specs
        .iter()
        .zip(raw.operands.iter())
        .find_map(|(spec, operand)| match (spec.kind.as_str(), operand) {
            ("Addr8", RawOperand::I8(value)) => Some(raw.offset.wrapping_add_signed(*value as i32)),
            ("Addr32", RawOperand::I32(value)) => Some(raw.offset.wrapping_add_signed(*value)),
            _ => None,
        })
    else {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    };

    let args = operand_specs
        .iter()
        .zip(raw.operands.iter())
        .filter_map(|(spec, operand)| match spec.kind.as_str() {
            "Addr8" | "Addr32" => None,
            _ => Some(lower_typed_value(operand, spec)),
        })
        .collect();

    Ok(Some(SemanticOp::Branch { kind, target, args }))
}
pub(super) fn lower_switch_imm(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(raw.name.as_str(), "SwitchImm" | "SwitchImmLong") || raw.operands.len() != 5 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::SwitchImm {
        input: operand_specs
            .first()
            .map(|spec| lower_typed_value(&raw.operands[0], spec))
            .unwrap_or_else(|| lower_value(&raw.operands[0])),
        table_offset: raw_u32(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        default_displacement: raw_i32(&raw.operands[2]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        min_case: raw_u32(&raw.operands[3]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
        max_case: raw_u32(&raw.operands[4]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
    }))
}
pub(super) fn lower_catch(raw: &RawInstruction) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "Catch" {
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
    Ok(Some(SemanticOp::Catch { dst }))
}
pub(super) fn lower_return(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "Ret" {
        return Ok(None);
    }
    let operand = raw
        .operands
        .first()
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let operand_spec = operand_specs
        .first()
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::Return {
        value: lower_typed_value(operand, operand_spec),
    }))
}
pub(super) fn lower_throw(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "Throw" {
        return Ok(None);
    }
    let operand = raw
        .operands
        .first()
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let operand_spec = operand_specs
        .first()
        .ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    Ok(Some(SemanticOp::Throw {
        value: lower_typed_value(operand, operand_spec),
    }))
}

pub(super) fn lower_control_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_branch(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_catch(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_switch_imm(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_throw(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_return(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
