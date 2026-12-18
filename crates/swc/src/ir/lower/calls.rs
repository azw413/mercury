//! Call, construction, builtin, and direct-eval lowering.

//! The functions in this module are internal lowering helpers shared through the
//! parent lowering dispatcher; they are not public API.

use super::*;

pub(super) fn lower_call_builtin(
    raw: &RawInstruction,
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "CallBuiltin" || raw.operands.len() != 3 {
        return Ok(None);
    }
    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let builtin = raw_u32(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    let argc = raw_u32(&raw.operands[2]).ok_or_else(|| LoweringError::InvalidOperandShape {
        name: raw.name.clone(),
    })?;
    Ok(Some(SemanticOp::CallBuiltin { dst, builtin, argc }))
}
pub(super) fn lower_construct(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "Construct" || raw.operands.len() != 3 || operand_specs.len() != 3 {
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
    let argument_count = lower_typed_value(&raw.operands[2], &operand_specs[2]);
    Ok(Some(SemanticOp::Construct {
        dst,
        callee,
        argument_count,
    }))
}
pub(super) fn lower_call(raw: &RawInstruction) -> Result<Option<SemanticOp>, LoweringError> {
    let Some(suffix) = raw.name.strip_prefix("Call") else {
        return Ok(None);
    };

    if raw.operands.len() < 2 {
        return Err(LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        });
    }

    let dst =
        lower_register(&raw.operands[0]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;
    let callee =
        lower_register(&raw.operands[1]).ok_or_else(|| LoweringError::InvalidOperandShape {
            name: raw.name.clone(),
        })?;

    let (this_arg, args) = match suffix {
        "1" | "2" | "3" | "4" => {
            let this_arg = raw
                .operands
                .get(2)
                .and_then(lower_register)
                .ok_or_else(|| LoweringError::InvalidOperandShape {
                    name: raw.name.clone(),
                })?;
            let args = raw
                .operands
                .iter()
                .skip(3)
                .map(|operand| {
                    lower_register(operand)
                        .map(Value::Register)
                        .unwrap_or_else(|| lower_value(operand))
                })
                .collect();
            (Some(this_arg), args)
        }
        "" | "Long" => {
            let args = raw.operands.iter().skip(2).map(lower_value).collect();
            (None, args)
        }
        _ => {
            return Ok(None);
        }
    };

    Ok(Some(SemanticOp::Call {
        dst,
        callee,
        this_arg,
        args,
    }))
}
pub(super) fn lower_direct_eval(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if raw.name != "DirectEval" || raw.operands.len() != 3 || operand_specs.len() != 3 {
        return Ok(None);
    }
    Ok(Some(SemanticOp::DirectEval {
        dst: lower_register(&raw.operands[0]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        callee: lower_register(&raw.operands[1]).ok_or_else(|| {
            LoweringError::InvalidOperandShape {
                name: raw.name.clone(),
            }
        })?,
        argument: lower_typed_value(&raw.operands[2], &operand_specs[2]),
    }))
}

pub(super) fn lower_call_instruction(
    raw: &RawInstruction,
    operand_specs: &[InstructionOperandSpec],
) -> Result<Option<SemanticOp>, LoweringError> {
    if let Some(op) = lower_call_builtin(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_construct(raw, operand_specs)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_call(raw)? {
        return Ok(Some(op));
    }
    if let Some(op) = lower_direct_eval(raw, operand_specs)? {
        return Ok(Some(op));
    }
    Ok(None)
}
