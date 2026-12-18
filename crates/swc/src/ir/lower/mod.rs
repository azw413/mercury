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

use arithmetic::{lower_binary, lower_increment, lower_unary};
use calls::{lower_call, lower_call_builtin, lower_construct, lower_direct_eval};
use control::{lower_branch, lower_catch, lower_return, lower_switch_imm, lower_throw};
use environments::{
    lower_closure, lower_create_environment, lower_get_environment, lower_load_from_environment,
    lower_store_to_environment,
};
use frames::{
    lower_complete_generator, lower_create_generator, lower_create_this,
    lower_get_arguments_length, lower_get_arguments_prop_by_value, lower_get_next_pname,
    lower_get_pname_list, lower_iterator_begin, lower_iterator_close, lower_iterator_next,
    lower_reify_arguments, lower_resume_generator, lower_save_generator, lower_start_generator,
};
use objects::{
    lower_new_array, lower_new_array_with_buffer, lower_new_object, lower_new_object_with_buffer,
    lower_new_object_with_parent,
};
use properties::{
    lower_delete_property_by_id, lower_delete_property_by_value, lower_property_define,
    lower_property_get, lower_property_get_by_value, lower_property_put,
    lower_property_put_by_value, lower_property_put_index, lower_property_put_own_by_value,
    lower_property_put_own_getter_setter_by_value,
};
use values::{
    lower_create_reg_exp, lower_declare_global, lower_get_global_object, lower_get_new_target,
    lower_load_immediate, lower_load_param, lower_load_this_ns, lower_move, lower_string_load,
};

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

    let op = if let Some(branch) = lower_branch(raw, spec.operands.as_slice())? {
        branch
    } else if let Some(call_builtin) = lower_call_builtin(raw)? {
        call_builtin
    } else if let Some(create_environment) = lower_create_environment(raw)? {
        create_environment
    } else if let Some(get_environment) = lower_get_environment(raw)? {
        get_environment
    } else if let Some(global_object) = lower_get_global_object(raw)? {
        global_object
    } else if let Some(get_new_target) = lower_get_new_target(raw)? {
        get_new_target
    } else if let Some(load_param) = lower_load_param(raw, spec.operands.as_slice())? {
        load_param
    } else if let Some(load_from_environment) =
        lower_load_from_environment(raw, spec.operands.as_slice())?
    {
        load_from_environment
    } else if let Some(load_immediate) = lower_load_immediate(raw, spec.operands.as_slice())? {
        load_immediate
    } else if let Some(closure) = lower_closure(raw, spec.operands.as_slice())? {
        closure
    } else if let Some(construct) = lower_construct(raw, spec.operands.as_slice())? {
        construct
    } else if let Some(create_generator) = lower_create_generator(raw, spec.operands.as_slice())? {
        create_generator
    } else if let Some(create_reg_exp) = lower_create_reg_exp(raw)? {
        create_reg_exp
    } else if let Some(create_this) = lower_create_this(raw, spec.operands.as_slice())? {
        create_this
    } else if let Some(load_this_ns) = lower_load_this_ns(raw)? {
        load_this_ns
    } else if let Some(mov) = lower_move(raw, spec.operands.as_slice())? {
        mov
    } else if let Some(new_object) = lower_new_object(raw)? {
        new_object
    } else if let Some(new_array) = lower_new_array(raw)? {
        new_array
    } else if let Some(new_object_with_buffer) = lower_new_object_with_buffer(raw)? {
        new_object_with_buffer
    } else if let Some(new_array_with_buffer) = lower_new_array_with_buffer(raw)? {
        new_array_with_buffer
    } else if let Some(new_object_with_parent) = lower_new_object_with_parent(raw)? {
        new_object_with_parent
    } else if let Some(binary) = lower_binary(raw, spec.operands.as_slice())? {
        binary
    } else if let Some(unary) = lower_unary(raw, spec.operands.as_slice())? {
        unary
    } else if let Some(property_get) = lower_property_get(raw, spec.operands.as_slice())? {
        property_get
    } else if let Some(property_get_by_value) =
        lower_property_get_by_value(raw, spec.operands.as_slice())?
    {
        property_get_by_value
    } else if let Some(property_put) = lower_property_put(raw, spec.operands.as_slice())? {
        property_put
    } else if let Some(property_put_by_value) =
        lower_property_put_by_value(raw, spec.operands.as_slice())?
    {
        property_put_by_value
    } else if let Some(property_put_own_by_value) =
        lower_property_put_own_by_value(raw, spec.operands.as_slice())?
    {
        property_put_own_by_value
    } else if let Some(property_put_own_getter_setter_by_value) =
        lower_property_put_own_getter_setter_by_value(raw, spec.operands.as_slice())?
    {
        property_put_own_getter_setter_by_value
    } else if let Some(property_define) = lower_property_define(raw, spec.operands.as_slice())? {
        property_define
    } else if let Some(property_put_index) =
        lower_property_put_index(raw, spec.operands.as_slice())?
    {
        property_put_index
    } else if let Some(increment) = lower_increment(raw, spec.operands.as_slice())? {
        increment
    } else if let Some(catch) = lower_catch(raw)? {
        catch
    } else if let Some(complete_generator) = lower_complete_generator(raw)? {
        complete_generator
    } else if let Some(get_arguments_length) = lower_get_arguments_length(raw)? {
        get_arguments_length
    } else if let Some(get_arguments_prop_by_value) =
        lower_get_arguments_prop_by_value(raw, spec.operands.as_slice())?
    {
        get_arguments_prop_by_value
    } else if let Some(get_next_pname) = lower_get_next_pname(raw)? {
        get_next_pname
    } else if let Some(get_pname_list) = lower_get_pname_list(raw)? {
        get_pname_list
    } else if let Some(iterator_begin) = lower_iterator_begin(raw)? {
        iterator_begin
    } else if let Some(iterator_close) = lower_iterator_close(raw, spec.operands.as_slice())? {
        iterator_close
    } else if let Some(iterator_next) = lower_iterator_next(raw, spec.operands.as_slice())? {
        iterator_next
    } else if let Some(reify_arguments) = lower_reify_arguments(raw)? {
        reify_arguments
    } else if let Some(resume_generator) = lower_resume_generator(raw, spec.operands.as_slice())? {
        resume_generator
    } else if let Some(save_generator) = lower_save_generator(raw, spec.operands.as_slice())? {
        save_generator
    } else if let Some(start_generator) = lower_start_generator(raw)? {
        start_generator
    } else if let Some(store_to_environment) =
        lower_store_to_environment(raw, spec.operands.as_slice())?
    {
        store_to_environment
    } else if let Some(switch_imm) = lower_switch_imm(raw, spec.operands.as_slice())? {
        switch_imm
    } else if let Some(call) = lower_call(raw)? {
        call
    } else if let Some(string_load) = lower_string_load(raw, spec.operands.as_slice())? {
        string_load
    } else if let Some(global_decl) = lower_declare_global(raw, spec.operands.as_slice())? {
        global_decl
    } else if let Some(delete_property_by_id) = lower_delete_property_by_id(raw)? {
        delete_property_by_id
    } else if let Some(delete_property_by_value) =
        lower_delete_property_by_value(raw, spec.operands.as_slice())?
    {
        delete_property_by_value
    } else if let Some(direct_eval) = lower_direct_eval(raw, spec.operands.as_slice())? {
        direct_eval
    } else if let Some(throw) = lower_throw(raw, spec.operands.as_slice())? {
        throw
    } else if let Some(ret) = lower_return(raw, spec.operands.as_slice())? {
        ret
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
