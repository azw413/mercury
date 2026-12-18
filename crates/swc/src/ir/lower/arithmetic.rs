//! Binary, unary, and increment arithmetic lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_binary(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "Add" => BinaryOpKind::Add,
        "AddN" => BinaryOpKind::AddN,
        "BitAnd" => BinaryOpKind::BitAnd,
        "BitOr" => BinaryOpKind::BitOr,
        "BitXor" => BinaryOpKind::BitXor,
        "Sub" => BinaryOpKind::Sub,
        "SubN" => BinaryOpKind::SubN,
        "Mul" => BinaryOpKind::Mul,
        "MulN" => BinaryOpKind::MulN,
        "Div" => BinaryOpKind::Div,
        "DivN" => BinaryOpKind::DivN,
        "Eq" => BinaryOpKind::Eq,
        "IsIn" => BinaryOpKind::IsIn,
        "LShift" => BinaryOpKind::LShift,
        "Mod" => BinaryOpKind::Mod,
        "Neq" => BinaryOpKind::Neq,
        "RShift" => BinaryOpKind::RShift,
        "StrictEq" => BinaryOpKind::StrictEq,
        "StrictNeq" => BinaryOpKind::StrictNeq,
        "Greater" => BinaryOpKind::Greater,
        "GreaterEqual" => BinaryOpKind::GreaterEqual,
        "InstanceOf" => BinaryOpKind::InstanceOf,
        "Less" => BinaryOpKind::Less,
        "LessEqual" => BinaryOpKind::LessEqual,
        "SelectObject" => BinaryOpKind::SelectObject,
        "URShift" => BinaryOpKind::URShift,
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
    let lhs = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let rhs = lower_typed_value(&raw.operands[2], &operand_specs[2]);

    Ok(Some(SemanticOp::Binary {
        kind,
        dst,
        lhs,
        rhs,
    }))
}
pub(super) fn lower_unary(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "AddEmptyString" => UnaryOpKind::AddEmptyString,
        "BitNot" => UnaryOpKind::BitNot,
        "Dec" => UnaryOpKind::Dec,
        "Not" => UnaryOpKind::Not,
        "Negate" => UnaryOpKind::Negate,
        "ToInt32" => UnaryOpKind::ToInt32,
        "ToNumber" => UnaryOpKind::ToNumber,
        "ToNumeric" => UnaryOpKind::ToNumeric,
        "TypeOf" => UnaryOpKind::TypeOf,
        _ => return Ok(None),
    };

    if raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let operand = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    Ok(Some(SemanticOp::Unary { kind, dst, operand }))
}
pub(super) fn lower_increment(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "Inc" || raw.operands.len() != 2 || operand_specs.len() != 2 {
        return Ok(None);
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let src = lower_typed_value(&raw.operands[1], &operand_specs[1]);

    Ok(Some(SemanticOp::Increment { dst, src }))
}

pub(super) fn lower_arithmetic_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_binary(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_unary(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_increment(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
