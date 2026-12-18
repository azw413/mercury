//! Property access, mutation, definition, and deletion lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_property_get(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "GetById" => PropertyAccessKind::ById,
        "GetByIdShort" => PropertyAccessKind::ByIdShort,
        "TryGetById" => PropertyAccessKind::TryById,
        "GetByIdLong" => PropertyAccessKind::ByIdLong,
        "TryGetByIdLong" => PropertyAccessKind::TryByIdLong,
        _ => return Ok(None),
    };

    if raw.operands.len() != 4 || operand_specs.len() != 4 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let object =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let cache_index =
        raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = raw_u32(&raw.operands[3]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::PropertyGet {
        kind,
        dst,
        object,
        cache_index,
        key,
    }))
}
pub(super) fn lower_property_get_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "GetByVal" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let object =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = lower_typed_value(&raw.operands[2], &operand_specs[2]);

    Ok(Some(SemanticOp::PropertyGetByValue { dst, object, key }))
}
pub(super) fn lower_property_put(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "PutById" => PropertyAccessKind::ById,
        "PutByIdLong" => PropertyAccessKind::ByIdLong,
        _ => return Ok(None),
    };

    if raw.operands.len() != 4 || operand_specs.len() != 4 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let cache_index =
        raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = raw_u32(&raw.operands[3]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::PropertyPut {
        kind,
        object,
        value,
        cache_index,
        key,
    }))
}
pub(super) fn lower_property_put_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "PutByVal" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let value = lower_typed_value(&raw.operands[2], &operand_specs[2]);

    Ok(Some(SemanticOp::PropertyPutByValue { object, key, value }))
}
pub(super) fn lower_property_put_own_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "PutOwnByVal" || raw.operands.len() != 4 || operand_specs.len() != 4 {
        return Ok(None);
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let value = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    let enumerable = lower_typed_value(&raw.operands[3], &operand_specs[3]);

    Ok(Some(SemanticOp::PropertyPutOwnByValue {
        object,
        key,
        value,
        enumerable,
    }))
}
pub(super) fn lower_property_put_own_getter_setter_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "PutOwnGetterSetterByVal" || raw.operands.len() != 5 || operand_specs.len() != 5
    {
        return Ok(None);
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let key = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let getter = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    let setter = lower_typed_value(&raw.operands[3], &operand_specs[3]);
    let enumerable = lower_typed_value(&raw.operands[4], &operand_specs[4]);

    Ok(Some(SemanticOp::PropertyPutOwnGetterSetterByValue {
        object,
        key,
        getter,
        setter,
        enumerable,
    }))
}
pub(super) fn lower_property_define(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    let kind = match raw.name.as_str() {
        "PutNewOwnById" => PropertyDefineKind::NewOwnById,
        "PutNewOwnByIdShort" => PropertyDefineKind::NewOwnByIdShort,
        "PutNewOwnByIdLong" => PropertyDefineKind::NewOwnByIdLong,
        _ => return Ok(None),
    };

    if raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let key = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::PropertyDefine {
        kind,
        object,
        value,
        key,
    }))
}
pub(super) fn lower_property_put_index(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(raw.name.as_str(), "PutOwnByIndex" | "PutOwnByIndexL") {
        return Ok(None);
    }
    if raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    let object =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let value = lower_typed_value(&raw.operands[1], &operand_specs[1]);
    let index = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;

    Ok(Some(SemanticOp::PropertyPutIndex {
        object,
        value,
        index,
    }))
}
pub(super) fn lower_delete_property_by_id(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if !matches!(raw.name.as_str(), "DelById" | "DelByIdLong") || raw.operands.len() != 3 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::DeletePropertyById {
        dst: lower_register(&raw.operands[0]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        object: lower_register(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        key: raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?,
    }))
}
pub(super) fn lower_delete_property_by_value(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "DelByVal" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::DeletePropertyByValue {
        dst: lower_register(&raw.operands[0]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        object: lower_register(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        key: lower_typed_value(&raw.operands[2], &operand_specs[2]),
    }))
}

pub(super) fn lower_property_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_property_get(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_get_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_put(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_put_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_put_own_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_put_own_getter_setter_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_define(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_property_put_index(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_delete_property_by_id(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_delete_property_by_value(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
