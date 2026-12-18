use crate::ir::raw::{RawFunction, RawInstruction, RawModule, RawOperand};
use crate::ir::semantic::{
    BinaryOpKind, BranchKind, ClosureKind, Immediate, PropertyAccessKind, PropertyDefineKind,
    Register, SemanticFunction, SemanticInstruction, SemanticModule, SemanticOp, UnaryOpKind,
    Value,
};
use crate::spec::{BytecodeSpec, InstructionOperandSpec, OperandMeaning};
use thiserror::Error;

mod arithmetic;
mod calls;
mod control;
mod environments;
mod frames;
mod objects;
mod properties;
mod values;

use arithmetic::lower_arithmetic_instruction;
use calls::lower_call_instruction;
use control::lower_control_instruction;
use environments::lower_environment_instruction;
use frames::lower_frame_instruction;
use objects::lower_object_instruction;
use properties::lower_property_instruction;
use values::lower_value_instruction;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
/// Error returned when raw bytecode cannot be lowered into semantic IR.
pub enum LoweringError {
    #[error("missing instruction spec for opcode {opcode} ({name})")]
    MissingInstructionSpec { opcode: u16, name: String },
    #[error("invalid operand shape for instruction {name}")]
    InvalidOperandShape { name: String },
    #[error("StringSwitchImm is not supported by the semantic IR")]
    StringSwitchImm,
}

/// Lowers a decoded raw module into the stable semantic IR.
pub fn lower_module(
    raw: &RawModule,
    bytecode_spec: &BytecodeSpec,
) -> Result<SemanticModule, LoweringError> {
    let mut functions = Vec::with_capacity(raw.functions.len());
    for function in &raw.functions {
        functions.push(lower_function(function, bytecode_spec)?);
    }

    Ok(SemanticModule {
        version: raw.version,
        functions,
    })
}

/// Lowers a single raw function into semantic IR.
pub fn lower_function(
    raw: &RawFunction,
    bytecode_spec: &BytecodeSpec,
) -> Result<SemanticFunction, LoweringError> {
    let mut instructions = Vec::with_capacity(raw.instructions.len());
    for instruction in &raw.instructions {
        instructions.push(lower_instruction(instruction, bytecode_spec)?);
    }

    Ok(SemanticFunction {
        function_index: raw.function_index,
        name: None,
        param_count: raw.param_count,
        frame_size: raw.frame_size,
        environment_size: raw.environment_size,
        instructions,
    })
}

/// Lowers a single raw instruction into its semantic form.
pub fn lower_instruction(
    raw: &RawInstruction,
    bytecode_spec: &BytecodeSpec,
) -> Result<SemanticInstruction, LoweringError> {
    let spec = bytecode_spec
        .instructions
        .iter()
        .find(|candidate| candidate.opcode == raw.opcode)
        .ok_or_else(|| LoweringError::MissingInstructionSpec {
            opcode: raw.opcode,
            name: raw.name.clone(),
        })?;

    let op = if let Some(control) = lower_control_instruction(raw, spec.operands.as_slice())? {
        control
    } else if let Some(call) = lower_call_instruction(raw, spec.operands.as_slice())? {
        call
    } else if let Some(environment) = lower_environment_instruction(raw, spec.operands.as_slice())?
    {
        environment
    } else if let Some(value) = lower_value_instruction(raw, spec.operands.as_slice())? {
        value
    } else if let Some(frame) = lower_frame_instruction(raw, spec.operands.as_slice())? {
        frame
    } else if let Some(object) = lower_object_instruction(raw, spec.operands.as_slice())? {
        object
    } else if let Some(arithmetic) = lower_arithmetic_instruction(raw, spec.operands.as_slice())? {
        arithmetic
    } else if let Some(property) = lower_property_instruction(raw, spec.operands.as_slice())? {
        property
    } else if raw.name == "StringSwitchImm" {
        return Err(LoweringError::StringSwitchImm);
    } else {
        SemanticOp::Raw {
            mnemonic: raw.name.clone(),
            operands: spec
                .operands
                .iter()
                .zip(raw.operands.iter())
                .map(|(operand_spec, operand)| lower_typed_value(operand, operand_spec))
                .collect(),
        }
    };

    Ok(SemanticInstruction {
        offset: raw.offset,
        op,
    })
}

fn lower_value(operand: &RawOperand) -> Value {
    match operand {
        RawOperand::U8(value) => Value::U32(*value as u32),
        RawOperand::U16(value) => Value::U32(*value as u32),
        RawOperand::U32(value) => Value::U32(*value),
        RawOperand::I8(value) => Value::I32(*value as i32),
        RawOperand::I32(value) => Value::I32(*value),
        RawOperand::F64(value) => Value::F64(*value),
    }
}

fn lower_typed_value(operand: &RawOperand, operand_spec: &InstructionOperandSpec) -> Value {
    match operand_spec.kind.as_str() {
        "Reg8" | "Reg32" => lower_register(operand)
            .map(Value::Register)
            .unwrap_or_else(|| lower_value(operand)),
        _ => lower_value(operand),
    }
}

fn lower_register(operand: &RawOperand) -> Option<Register> {
    match operand {
        RawOperand::U8(value) => Some(Register(*value as u32)),
        RawOperand::U32(value) => Some(Register(*value)),
        _ => None,
    }
}

fn raw_u32(operand: &RawOperand) -> Option<u32> {
    match operand {
        RawOperand::U8(value) => Some(*value as u32),
        RawOperand::U16(value) => Some(*value as u32),
        RawOperand::U32(value) => Some(*value),
        RawOperand::I8(value) => Some(*value as i32 as u32),
        RawOperand::I32(value) => Some(*value as u32),
        _ => None,
    }
}

fn raw_i32(operand: &RawOperand) -> Option<i32> {
    match operand {
        RawOperand::U8(value) => Some(*value as i32),
        RawOperand::U16(value) => Some(*value as i32),
        RawOperand::U32(value) => Some(*value as i32),
        RawOperand::I8(value) => Some(*value as i32),
        RawOperand::I32(value) => Some(*value),
        _ => None,
    }
}

fn raw_f64(operand: &RawOperand) -> Option<f64> {
    match operand {
        RawOperand::F64(value) => Some(*value),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
