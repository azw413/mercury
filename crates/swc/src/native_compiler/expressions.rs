//! Expression, property, call, template, and construction compilation.
//!
//! This module owns source expression lowering and the closely coupled property
//! access/assignment emission helpers. Function pipeline management, scope
//! construction, register allocation, and final backend layout remain outside it.

use super::literals::{
    BufferedLiteral, buffered_expression, buffered_key, buffered_property_name,
    encode_buffered_literal,
};
use super::*;

impl Compiler {
    pub(super) fn emit_require_object_coercible(&mut self, value: u8) -> Result<(), Error> {
        let nullish = self.alloc_register()?;
        self.emit("LoadConstNull", vec![reg(nullish)]);
        self.emit("Eq", vec![reg(nullish), reg(nullish), reg(value)]);
        let valid = self.new_label();
        self.emit_branch("JmpFalseLong", valid, Some(nullish));
        let message = self.compile_string_value("Cannot destructure 'undefined' or 'null'.")?;
        let thrown = self.emit_builtin_call("throwTypeError", &[message])?;
        self.release_register(thrown)?;
        self.release_register(message)?;
        self.mark_label(valid)?;
        self.release_register(nullish)
    }

    pub(super) fn emit_excluded_property(&mut self, excluded: u8, key: u8) -> Result<(), Error> {
        let zero = self.alloc_register()?;
        self.emit("LoadConstZero", vec![reg(zero)]);
        self.emit_define_own(excluded, zero, key);
        self.release_register(zero)
    }

    pub(super) fn emit_builtin_call(
        &mut self,
        name: &'static str,
        arguments: &[u8],
    ) -> Result<u8, Error> {
        let argument_count = u8::try_from(arguments.len() + 1)
            .map_err(|_| Error::Unsupported("too many builtin arguments".into()))?;
        let builtin = self.builtin_ids.get(name).copied().ok_or_else(|| {
            Error::Unsupported(format!(
                "builtin {name} is unavailable in HBC {}",
                self.version
            ))
        })?;
        let builtin = u8::try_from(builtin).map_err(|_| {
            Error::Unsupported(format!(
                "builtin {name} index does not fit CallBuiltin in HBC {}",
                self.version
            ))
        })?;
        self.max_call_arguments = self.max_call_arguments.max(u16::from(argument_count));
        for (index, argument) in arguments.iter().enumerate() {
            self.emit_frame_move(*argument, (index + 1) as u16);
        }
        let output = self.alloc_register()?;
        self.emit(
            "CallBuiltin",
            vec![
                reg(output),
                DecodedOperand::U8(builtin),
                DecodedOperand::U8(argument_count),
            ],
        );
        Ok(output)
    }

    pub(super) fn emit_binary_operation(
        &mut self,
        operator: BinaryOp,
        left: u8,
        right: u8,
    ) -> Result<(), Error> {
        if operator == BinaryOp::Exp {
            let output = self.emit_builtin_call("exponentiationOperator", &[left, right])?;
            self.emit("Mov", vec![reg(left), reg(output)]);
            return self.release_register(output);
        }
        let opcode = binary_opcode(operator).ok_or_else(|| {
            Error::Unsupported(format!(
                "binary operator `{operator}` is not supported by native compilation yet"
            ))
        })?;
        let (left_source, right_source) = self.take_binary_operand_moves(left, right);
        self.emit(opcode, vec![reg(left), reg(left_source), reg(right_source)]);
        Ok(())
    }

    pub(super) fn take_binary_operand_moves(&mut self, left: u8, right: u8) -> (u8, u8) {
        let right_source = self.take_last_move(right).unwrap_or(right);
        let left_source = self
            .take_last_move(left)
            .or_else(|| self.take_move_before_independent_result(left, right))
            .unwrap_or(left);
        (left_source, right_source)
    }

    /// Forward a register copy directly into its consumer. A label or outgoing
    /// frame move at either boundary makes this local rewrite unsafe.
    pub(super) fn take_last_move(&mut self, destination: u8) -> Option<u8> {
        let index = self.instructions.len().checked_sub(1)?;
        if !self.can_remove_trailing_instructions(index) {
            return None;
        }
        let source = match &self.instructions[index] {
            instruction
                if instruction.name == "Mov"
                    && instruction.operands.first() == Some(&reg(destination))
                    && instruction.operands.len() == 2 =>
            {
                match instruction.operands[1] {
                    DecodedOperand::U8(source) => source,
                    _ => return None,
                }
            }
            _ => return None,
        };
        self.instructions.pop();
        Some(source)
    }

    pub(super) fn emit_final_value(&mut self, opcode: &str, value: u8) {
        let source = self.take_last_move(value).unwrap_or(value);
        self.emit(opcode, vec![reg(source)]);
    }

    /// Fold the left operand of a binary operation when the right operand is a
    /// single independent definition, such as `local | 0`. The intervening
    /// instruction must not read registers or overwrite the move's source.
    pub(super) fn take_move_before_independent_result(
        &mut self,
        destination: u8,
        result_register: u8,
    ) -> Option<u8> {
        let index = self.instructions.len().checked_sub(2)?;
        if !self.can_remove_trailing_instructions(index) {
            return None;
        }
        let source = match &self.instructions[index] {
            instruction
                if instruction.name == "Mov"
                    && instruction.operands.first() == Some(&reg(destination))
                    && instruction.operands.len() == 2 =>
            {
                match instruction.operands[1] {
                    DecodedOperand::U8(source) => source,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let result = &self.instructions[index + 1];
        if source == result_register
            || result.operands.first() != Some(&reg(result_register))
            || result.operands[1..]
                .iter()
                .any(|operand| matches!(operand, DecodedOperand::U8(_)))
        {
            return None;
        }
        self.instructions.remove(index);
        Some(source)
    }

    pub(super) fn can_remove_trailing_instructions(&self, start: usize) -> bool {
        !self.labels.iter().flatten().any(|label| *label >= start)
            && !self
                .frame_moves
                .iter()
                .any(|pending| pending.instruction >= start)
    }

    pub(super) fn compile_expression(&mut self, expression: &Expr) -> Result<u8, Error> {
        match expression {
            Expr::Lit(literal) => self.compile_literal(literal),
            Expr::Array(array) => self.compile_array(array),
            Expr::Object(object) => self.compile_object(object),
            Expr::This(_) => {
                if self.current_function_kind == NativeFunctionKind::Arrow {
                    return self.compile_identifier(LEXICAL_THIS_BINDING);
                }
                let output = self.alloc_register()?;
                self.emit_this_load(output);
                Ok(output)
            }
            Expr::MetaProp(property) if property.kind == MetaPropKind::NewTarget => {
                let output = self.alloc_register()?;
                self.emit("GetNewTarget", vec![reg(output)]);
                Ok(output)
            }
            Expr::Ident(identifier) => self.compile_identifier(identifier.sym.as_ref()),
            Expr::Paren(expression) => self.compile_expression(&expression.expr),
            Expr::Seq(sequence) => {
                let Some((last, prefix)) = sequence.exprs.split_last() else {
                    return Err(Error::Unsupported("empty sequence expression".into()));
                };
                for expression in prefix {
                    let result = self.compile_expression(expression)?;
                    self.release_register(result)?;
                }
                self.compile_expression(last)
            }
            Expr::Unary(expression) => self.compile_unary(expression.op, &expression.arg),
            Expr::Cond(expression) => {
                self.compile_conditional(&expression.test, &expression.cons, &expression.alt)
            }
            Expr::Bin(expression)
                if matches!(
                    expression.op,
                    BinaryOp::LogicalAnd | BinaryOp::LogicalOr | BinaryOp::NullishCoalescing
                ) =>
            {
                self.compile_short_circuit(expression.op, &expression.left, &expression.right)
            }
            Expr::Bin(expression) => {
                let left = self.compile_expression(&expression.left)?;
                let right = self.compile_expression(&expression.right)?;
                self.emit_binary_operation(expression.op, left, right)?;
                self.release_register(right)?;
                Ok(left)
            }
            Expr::Member(member) => self.compile_member_read(member),
            Expr::Assign(assignment) if assignment.op == AssignOp::Assign => {
                self.compile_assignment(&assignment.left, &assignment.right)
            }
            Expr::Assign(assignment) => {
                self.compile_compound_assignment(assignment.op, &assignment.left, &assignment.right)
            }
            Expr::Update(update) => self.compile_update(update.op, update.prefix, &update.arg),
            Expr::Call(call) => self.compile_call(call),
            Expr::Tpl(template) => self.compile_template(template),
            Expr::TaggedTpl(tagged) => self.compile_tagged_template(tagged),
            Expr::New(expression) => self.compile_new(expression),
            Expr::Fn(function) => {
                let name = function
                    .ident
                    .as_ref()
                    .map(|identifier| identifier.sym.to_string())
                    .unwrap_or_default();
                let function_id = self.register_function(name, &function.function)?;
                self.emit_create_closure(function_id)
            }
            Expr::Arrow(arrow) => {
                let function_id = self.register_arrow(arrow)?;
                self.emit_create_closure(function_id)
            }
            other => Err(unsupported_expression(other)),
        }
    }

    pub(super) fn compile_array(
        &mut self,
        array: &swc_core::ecma::ast::ArrayLit,
    ) -> Result<u8, Error> {
        if array
            .elems
            .iter()
            .flatten()
            .any(|element| element.spread.is_some())
        {
            let output = self.alloc_register()?;
            self.emit("NewArray", vec![reg(output), DecodedOperand::U16(0)]);
            let next_index = self.alloc_register()?;
            self.emit("LoadConstZero", vec![reg(next_index)]);
            for element in &array.elems {
                if let Some(element) = element {
                    let value = self.compile_expression(&element.expr)?;
                    if element.spread.is_some() {
                        let updated =
                            self.emit_builtin_call("arraySpread", &[output, value, next_index])?;
                        self.emit("Mov", vec![reg(next_index), reg(updated)]);
                        self.release_register(updated)?;
                    } else {
                        self.emit_define_own(output, value, next_index);
                        self.emit("Inc", vec![reg(next_index), reg(next_index)]);
                    }
                    self.release_register(value)?;
                } else {
                    self.emit("Inc", vec![reg(next_index), reg(next_index)]);
                }
            }
            self.emit_put_by_id(output, next_index, "length")?;
            self.release_register(next_index)?;
            return Ok(output);
        }

        // The dense opcodes index existing elements, so they are only safe
        // while every literal index fits the NewArray size hint (u16).
        let dense = array.elems.len() <= usize::from(u16::MAX);
        let length = u16::try_from(array.elems.len()).unwrap_or(0);
        let output = self.alloc_register()?;
        self.emit("NewArray", vec![reg(output), DecodedOperand::U16(length)]);
        for (index, element) in array.elems.iter().enumerate() {
            let Some(element) = element else {
                continue;
            };
            let value = self.compile_expression(&element.expr)?;
            let value_source = self.take_last_move(value).unwrap_or(value);
            if dense {
                if let Ok(index) = u8::try_from(index) {
                    let opcode = if self.version >= 98 {
                        "DefineOwnInDenseArray"
                    } else {
                        "PutOwnByIndex"
                    };
                    self.emit(
                        opcode,
                        vec![reg(output), reg(value_source), DecodedOperand::U8(index)],
                    );
                } else {
                    let opcode = if self.version >= 98 {
                        "DefineOwnInDenseArrayL"
                    } else {
                        "PutOwnByIndexL"
                    };
                    let index = if self.version >= 98 {
                        DecodedOperand::U16(index as u16)
                    } else {
                        DecodedOperand::U32(index as u32)
                    };
                    self.emit(opcode, vec![reg(output), reg(value_source), index]);
                }
            } else {
                let index = u32::try_from(index)
                    .map_err(|_| Error::Unsupported("array literal index exceeds u32".into()))?;
                let (short, long) = if self.version >= 98 {
                    ("DefineOwnByIndex", "DefineOwnByIndexL")
                } else {
                    ("PutOwnByIndex", "PutOwnByIndexL")
                };
                if let Ok(index) = u8::try_from(index) {
                    self.emit(
                        short,
                        vec![reg(output), reg(value_source), DecodedOperand::U8(index)],
                    );
                } else {
                    self.emit(
                        long,
                        vec![reg(output), reg(value_source), DecodedOperand::U32(index)],
                    );
                }
            }
            self.release_register(value)?;
        }
        if length == 0 && !array.elems.is_empty() {
            let length_register = self.alloc_register()?;
            self.emit_number(length_register, array.elems.len() as f64);
            self.emit_put_by_id(output, length_register, "length")?;
            self.release_register(length_register)?;
        }
        Ok(output)
    }

    pub(super) fn compile_object(
        &mut self,
        object: &swc_core::ecma::ast::ObjectLit,
    ) -> Result<u8, Error> {
        if self.version >= 98
            && object.props.len() > usize::from(u16::MAX)
            && let Some(output) = self.compile_buffered_object(object)?
        {
            return Ok(output);
        }
        let output = self.alloc_register()?;
        self.emit("NewObject", vec![reg(output)]);
        for property in &object.props {
            let PropOrSpread::Prop(property) = property else {
                let PropOrSpread::Spread(spread) = property else {
                    unreachable!();
                };
                let source = self.compile_expression(&spread.expr)?;
                let copied = self.emit_builtin_call("copyDataProperties", &[output, source])?;
                self.release_register(copied)?;
                self.release_register(source)?;
                continue;
            };
            match &**property {
                Prop::Shorthand(identifier) => {
                    let key = self.compile_string_value(identifier.sym.as_ref())?;
                    let value = self.compile_identifier(identifier.sym.as_ref())?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::KeyValue(property) => {
                    if is_proto_setter_name(&property.key) {
                        let parent = self.compile_expression(&property.value)?;
                        let updated =
                            self.emit_builtin_call("silentSetPrototypeOf", &[output, parent])?;
                        self.release_register(updated)?;
                        self.release_register(parent)?;
                        continue;
                    }
                    let key = self.compile_property_name(&property.key)?;
                    let value = self.compile_expression(&property.value)?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Method(method) => {
                    let key = self.compile_property_name(&method.key)?;
                    let name = property_function_name(&method.key, "");
                    let function_id = self.register_function(name, &method.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Getter(getter) => {
                    let key = self.compile_property_name(&getter.key)?;
                    let name = property_function_name(&getter.key, "get ");
                    let function_id = self.register_accessor(name, &getter.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_accessor(output, key, Some(value), None)?;
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Setter(setter) => {
                    let key = self.compile_property_name(&setter.key)?;
                    let name = property_function_name(&setter.key, "set ");
                    let function_id = self.register_accessor(name, &setter.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_accessor(output, key, None, Some(value))?;
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Assign(_) => {
                    return Err(Error::Unsupported(
                        "assignment properties are not valid in object literals".into(),
                    ));
                }
            }
        }
        Ok(output)
    }

    pub(super) fn compile_buffered_object(
        &mut self,
        object: &swc_core::ecma::ast::ObjectLit,
    ) -> Result<Option<u8>, Error> {
        let mut keys = Vec::with_capacity(object.props.len());
        let mut values = Vec::with_capacity(object.props.len());
        let mut seen_keys = HashSet::with_capacity(object.props.len());
        for property in &object.props {
            let PropOrSpread::Prop(property) = property else {
                return Ok(None);
            };
            let Prop::KeyValue(property) = &**property else {
                return Ok(None);
            };
            if is_proto_setter_name(&property.key) {
                return Ok(None);
            }
            let Some(key) = buffered_property_name(&property.key) else {
                return Ok(None);
            };
            // Duplicate keys corrupt the hidden class: its property count
            // would exceed the buffered key count.
            if !seen_keys.insert(buffered_key(&key)) {
                return Ok(None);
            }
            let Some(value) = buffered_expression(&property.value) else {
                return Ok(None);
            };
            keys.push(key);
            values.push(value);
        }

        let key_offset = u32::try_from(self.object_key_buffer.len())
            .map_err(|_| Error::Unsupported("object key buffer exceeds HBC 98".into()))?;
        let value_offset = u32::try_from(self.literal_value_buffer.len())
            .map_err(|_| Error::Unsupported("literal value buffer exceeds HBC 98".into()))?;
        let num_props = u32::try_from(keys.len())
            .map_err(|_| Error::Unsupported("too many properties in object shape".into()))?;
        for key in keys {
            let key = self.intern_buffered_literal(key)?;
            if let LiteralValue::String(id) = key {
                self.string_kinds[id as usize] = StringKind::Identifier;
            }
            encode_buffered_literal(&mut self.object_key_buffer, key);
        }
        for value in values {
            let value = self.intern_buffered_literal(value)?;
            encode_buffered_literal(&mut self.literal_value_buffer, value);
        }
        let shape_index = u32::try_from(self.object_shape_table.len())
            .map_err(|_| Error::Unsupported("too many HBC 98 object shapes".into()))?;
        self.object_shape_table.push(ShapeTableEntry {
            key_buffer_offset: key_offset,
            num_props,
        });
        let output = self.alloc_register()?;
        if let (Ok(shape_index), Ok(value_offset)) =
            (u16::try_from(shape_index), u16::try_from(value_offset))
        {
            self.emit(
                "NewObjectWithBuffer",
                vec![
                    reg(output),
                    DecodedOperand::U16(shape_index),
                    DecodedOperand::U16(value_offset),
                ],
            );
        } else {
            self.emit(
                "NewObjectWithBufferLong",
                vec![
                    reg(output),
                    DecodedOperand::U32(shape_index),
                    DecodedOperand::U32(value_offset),
                ],
            );
        }
        Ok(Some(output))
    }

    pub(super) fn intern_buffered_literal(
        &mut self,
        value: BufferedLiteral,
    ) -> Result<LiteralValue, Error> {
        Ok(match value {
            BufferedLiteral::Null => LiteralValue::Null,
            BufferedLiteral::Undefined => LiteralValue::Undefined,
            BufferedLiteral::Bool(value) => LiteralValue::Bool(value),
            BufferedLiteral::Number(value) => LiteralValue::Number(value),
            BufferedLiteral::String(value) => {
                LiteralValue::String(self.intern(value, StringKind::String)?)
            }
        })
    }

    pub(super) fn compile_property_name(&mut self, name: &PropName) -> Result<u8, Error> {
        match name {
            PropName::Ident(identifier) => self.compile_string_value(identifier.sym.as_ref()),
            PropName::Str(string) => {
                let value = match string.value.as_str() {
                    Some(value) => HbcString::from(value),
                    None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
                };
                self.compile_hbc_string_value(value)
            }
            PropName::Num(number) => {
                let output = self.alloc_register()?;
                self.emit_number(output, number.value);
                Ok(output)
            }
            PropName::Computed(property) => self.compile_expression(&property.expr),
            PropName::BigInt(_) => Err(Error::Unsupported(
                "BigInt property names are not supported by native compilation yet".into(),
            )),
        }
    }

    pub(super) fn compile_string_value(&mut self, value: &str) -> Result<u8, Error> {
        self.compile_hbc_string_value(value.into())
    }

    pub(super) fn compile_wtf8_string_value(&mut self, value: &Wtf8Atom) -> Result<u8, Error> {
        self.compile_hbc_string_value(match value.as_str() {
            Some(value) => HbcString::from(value),
            None => HbcString::Utf16(value.to_ill_formed_utf16().collect()),
        })
    }

    pub(super) fn compile_hbc_string_value(&mut self, value: HbcString) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        let id = self.intern(value, StringKind::String)?;
        self.emit_load_string(output, id);
        Ok(output)
    }

    pub(super) fn emit_define_own(&mut self, object: u8, value: u8, key: u8) {
        let opcode = if self.version >= 98 {
            "DefineOwnByVal"
        } else {
            "PutOwnByVal"
        };
        self.emit(
            opcode,
            vec![reg(object), reg(value), reg(key), DecodedOperand::U8(1)],
        );
    }

    pub(super) fn emit_define_accessor(
        &mut self,
        object: u8,
        key: u8,
        getter: Option<u8>,
        setter: Option<u8>,
    ) -> Result<(), Error> {
        let missing = self.alloc_register()?;
        self.emit("LoadConstUndefined", vec![reg(missing)]);
        let opcode = if self.version >= 98 {
            "DefineOwnGetterSetterByVal"
        } else {
            "PutOwnGetterSetterByVal"
        };
        self.emit(
            opcode,
            vec![
                reg(object),
                reg(key),
                reg(getter.unwrap_or(missing)),
                reg(setter.unwrap_or(missing)),
                DecodedOperand::U8(1),
            ],
        );
        self.release_register(missing)
    }

    pub(super) fn compile_conditional(
        &mut self,
        test: &Expr,
        consequent: &Expr,
        alternative: &Expr,
    ) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        let alternative_label = self.new_label();
        let end = self.new_label();
        let test = self.compile_expression(test)?;
        self.emit_branch("JmpFalseLong", alternative_label, Some(test));
        self.release_register(test)?;

        let consequent = self.compile_expression(consequent)?;
        self.emit("Mov", vec![reg(output), reg(consequent)]);
        self.release_register(consequent)?;
        self.emit_branch("JmpLong", end, None);

        self.mark_label(alternative_label)?;
        let alternative = self.compile_expression(alternative)?;
        self.emit("Mov", vec![reg(output), reg(alternative)]);
        self.release_register(alternative)?;
        self.mark_label(end)?;
        Ok(output)
    }

    pub(super) fn compile_short_circuit(
        &mut self,
        operator: BinaryOp,
        left: &Expr,
        right: &Expr,
    ) -> Result<u8, Error> {
        let output = self.compile_expression(left)?;
        let end = self.new_label();
        match operator {
            BinaryOp::LogicalAnd => self.emit_branch("JmpFalseLong", end, Some(output)),
            BinaryOp::LogicalOr => self.emit_branch("JmpTrueLong", end, Some(output)),
            BinaryOp::NullishCoalescing => {
                let evaluate_right = self.new_label();
                self.emit_branch("JmpUndefinedLong", evaluate_right, Some(output));
                let is_null = self.alloc_register()?;
                self.emit("LoadConstNull", vec![reg(is_null)]);
                self.emit("StrictEq", vec![reg(is_null), reg(output), reg(is_null)]);
                self.emit_branch("JmpFalseLong", end, Some(is_null));
                self.release_register(is_null)?;
                self.mark_label(evaluate_right)?;
            }
            _ => unreachable!(),
        }

        let right = self.compile_expression(right)?;
        self.emit("Mov", vec![reg(output), reg(right)]);
        self.release_register(right)?;
        self.mark_label(end)?;
        Ok(output)
    }

    pub(super) fn compile_literal(&mut self, literal: &Lit) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        match literal {
            Lit::Null(_) => self.emit("LoadConstNull", vec![reg(output)]),
            Lit::Bool(value) => self.emit(
                if value.value {
                    "LoadConstTrue"
                } else {
                    "LoadConstFalse"
                },
                vec![reg(output)],
            ),
            Lit::Num(number) => self.emit_number(output, number.value),
            Lit::Str(string) => {
                let value = match string.value.as_str() {
                    Some(value) => HbcString::from(value),
                    None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
                };
                let id = self.intern(value, StringKind::String)?;
                self.emit_load_string(output, id);
            }
            Lit::Regex(regex) => {
                let operands = match self.reg_exp_operands(&regex.exp, &regex.flags) {
                    Ok(operands) => operands,
                    Err(error) => {
                        self.release_register(output)?;
                        return Err(error);
                    }
                };
                let mut instruction = operands.map(DecodedOperand::U32).to_vec();
                instruction.insert(0, reg(output));
                self.emit("CreateRegExp", instruction);
                self.emit_regex_group_names(output, operands[2])?;
            }
            _ => {
                self.release_register(output)?;
                return Err(Error::Unsupported(
                    "this literal kind is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(output)
    }

    pub(super) fn emit_number(&mut self, output: u8, value: f64) {
        if value == 0.0 && value.is_sign_positive() {
            self.emit("LoadConstZero", vec![reg(output)]);
        } else if value.fract() == 0.0 && (0.0..=255.0).contains(&value) {
            self.emit(
                "LoadConstUInt8",
                vec![reg(output), DecodedOperand::U8(value as u8)],
            );
        } else if value.fract() == 0.0 && value >= i32::MIN as f64 && value <= i32::MAX as f64 {
            self.emit(
                "LoadConstInt",
                vec![reg(output), DecodedOperand::I32(value as i32)],
            );
        } else {
            self.emit(
                "LoadConstDouble",
                vec![reg(output), DecodedOperand::F64(value)],
            );
        }
    }

    pub(super) fn compile_identifier(&mut self, name: &str) -> Result<u8, Error> {
        match self.resolve_binding(name)? {
            BindingLocation::Local {
                environment,
                binding,
            } => {
                let output = self.alloc_register()?;
                if let Some(register) = binding.register {
                    self.emit("Mov", vec![reg(output), reg(register)]);
                } else {
                    self.emit(
                        "LoadFromEnvironment",
                        vec![
                            reg(output),
                            reg(environment),
                            DecodedOperand::U8(binding.slot),
                        ],
                    );
                }
                self.emit_tdz_check(output, binding.kind);
                Ok(output)
            }
            BindingLocation::Parent { level, binding } => {
                let output = self.alloc_register()?;
                let environment = if let Some(environment) = self.cached_parent_environment(level) {
                    environment
                } else {
                    self.emit_get_environment(output, level)?;
                    output
                };
                self.emit(
                    "LoadFromEnvironment",
                    vec![
                        reg(output),
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                    ],
                );
                self.emit_tdz_check(output, binding.kind);
                Ok(output)
            }
            BindingLocation::Global => {
                let output = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(output)]);
                if name != "globalThis" {
                    self.emit_get_by_id(output, output, name, true)?;
                }
                Ok(output)
            }
        }
    }

    pub(super) fn emit_identifier_store(&mut self, name: &str, value: u8) -> Result<(), Error> {
        let location = self.resolve_binding(name)?;
        match location {
            BindingLocation::Local {
                environment,
                binding,
            } => self.emit_checked_binding_store(name, environment, binding, value)?,
            BindingLocation::Parent { level, binding } => {
                if let Some(environment) = self.cached_parent_environment(level) {
                    self.emit_checked_binding_store(name, environment, binding, value)?;
                } else {
                    let environment = self.alloc_register()?;
                    self.emit_get_environment(environment, level)?;
                    self.emit_checked_binding_store(name, environment, binding, value)?;
                    self.release_register(environment)?;
                }
            }
            BindingLocation::Global => {
                let global = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(global)]);
                self.emit_put_by_id(global, value, name)?;
                self.release_register(global)?;
            }
        }
        Ok(())
    }

    pub(super) fn emit_checked_binding_store(
        &mut self,
        name: &str,
        environment: u8,
        binding: Binding,
        value: u8,
    ) -> Result<(), Error> {
        if binding.kind.has_tdz() {
            let current = self.alloc_register()?;
            if let Some(register) = binding.register {
                self.emit("Mov", vec![reg(current), reg(register)]);
            } else {
                self.emit(
                    "LoadFromEnvironment",
                    vec![
                        reg(current),
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                    ],
                );
            }
            self.emit_tdz_check(current, binding.kind);
            self.release_register(current)?;
        }
        if binding.kind == BindingKind::Const {
            return self.emit_const_assignment_error(name);
        }
        if let Some(register) = binding.register {
            if !self.redirect_definition_on_store || !self.redirect_last_definition(register, value)
            {
                self.emit("Mov", vec![reg(register), reg(value)]);
            }
        } else {
            self.emit(
                "StoreToEnvironment",
                vec![
                    reg(environment),
                    DecodedOperand::U8(binding.slot),
                    reg(value),
                ],
            );
        }
        Ok(())
    }

    pub(super) fn redirect_last_definition(&mut self, output: u8, value: u8) -> bool {
        if self
            .labels
            .iter()
            .flatten()
            .any(|label| *label == self.instructions.len())
        {
            return false;
        }
        let Some(instruction) = self.instructions.last_mut() else {
            return false;
        };
        if !defines_first_register(&instruction.name)
            || instruction.operands.first() != Some(&reg(value))
        {
            return false;
        }
        instruction.operands[0] = reg(output);
        true
    }

    pub(super) fn emit_const_assignment_error(&mut self, name: &str) -> Result<(), Error> {
        self.max_call_arguments = self.max_call_arguments.max(2);
        let constructor = self.alloc_register()?;
        self.emit("GetGlobalObject", vec![reg(constructor)]);
        self.emit_get_by_id(constructor, constructor, "TypeError", true)?;

        let receiver = self.alloc_register()?;
        self.emit_create_this(receiver, constructor)?;
        let message =
            self.compile_string_value(&format!("Assignment to constant variable `{name}`"))?;
        self.emit_frame_move(receiver, 0);
        self.emit_frame_move(message, 1);

        let raw_result = self.alloc_register()?;
        self.emit(
            "Construct",
            vec![reg(raw_result), reg(constructor), DecodedOperand::U8(2)],
        );
        self.emit(
            "SelectObject",
            vec![reg(constructor), reg(receiver), reg(raw_result)],
        );
        self.release_register(raw_result)?;
        self.release_register(message)?;
        self.release_register(receiver)?;
        self.emit("Throw", vec![reg(constructor)]);
        self.release_register(constructor)
    }

    pub(super) fn emit_binding_initialization(
        &mut self,
        name: &str,
        value: u8,
    ) -> Result<(), Error> {
        match self.resolve_binding(name)? {
            BindingLocation::Local {
                environment,
                binding,
            } => {
                if let Some(register) = binding.register {
                    if !self.redirect_last_definition(register, value) {
                        self.emit("Mov", vec![reg(register), reg(value)]);
                    }
                } else {
                    self.emit(
                        "StoreToEnvironment",
                        vec![
                            reg(environment),
                            DecodedOperand::U8(binding.slot),
                            reg(value),
                        ],
                    );
                }
            }
            BindingLocation::Parent { level, binding } => {
                let cached_environment = self.cached_parent_environment(level);
                let environment = if let Some(environment) = cached_environment {
                    environment
                } else {
                    let environment = self.alloc_register()?;
                    self.emit_get_environment(environment, level)?;
                    environment
                };
                self.emit(
                    "StoreToEnvironment",
                    vec![
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                        reg(value),
                    ],
                );
                if cached_environment.is_none() {
                    self.release_register(environment)?;
                }
            }
            BindingLocation::Global => {
                let global = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(global)]);
                self.emit_put_by_id(global, value, name)?;
                self.release_register(global)?;
            }
        }
        Ok(())
    }

    pub(super) fn emit_tdz_check(&mut self, value: u8, kind: BindingKind) {
        if kind.has_tdz() {
            self.emit("ThrowIfEmpty", vec![reg(value), reg(value)]);
        }
    }

    pub(super) fn resolve_binding(&self, name: &str) -> Result<BindingLocation, Error> {
        if let Some(location) = self.resolve_exact_binding(name)? {
            return Ok(location);
        }
        if name == "arguments"
            && let Some(location) = self.resolve_exact_binding(LEXICAL_ARGUMENTS_BINDING)?
        {
            return Ok(location);
        }
        Ok(BindingLocation::Global)
    }

    pub(super) fn resolve_exact_binding(
        &self,
        name: &str,
    ) -> Result<Option<BindingLocation>, Error> {
        let mut current = self.scope.as_ref();
        let mut level = 0u16;
        while let Some(scope) = current {
            if let Some(binding) = scope.bindings.get(name) {
                if scope.function_id == self.current_function_id {
                    return Ok(Some(BindingLocation::Local {
                        environment: scope.environment_register,
                        binding: *binding,
                    }));
                }
                if binding.register.is_some() {
                    return Err(Error::Bytecode(format!(
                        "native compiler failed to environment-capture `{name}`"
                    )));
                }
                return Ok(Some(BindingLocation::Parent {
                    level: u8::try_from(level).map_err(|_| {
                        Error::Unsupported(
                            "closures nested more than 256 lexical levels are not supported".into(),
                        )
                    })?,
                    binding: *binding,
                }));
            }
            if scope.function_id != self.current_function_id {
                level += 1;
            }
            current = scope.parent.as_ref();
        }
        Ok(None)
    }

    pub(super) fn environment_register(&self) -> Result<u8, Error> {
        self.environment_register
            .ok_or_else(|| Error::Bytecode("native compiler has no active environment".into()))
    }

    pub(super) fn emit_get_environment(&mut self, output: u8, level: u8) -> Result<(), Error> {
        if self.version >= 98 {
            self.emit(
                "GetParentEnvironment",
                vec![reg(output), DecodedOperand::U8(level)],
            );
        } else {
            self.emit(
                "GetEnvironment",
                vec![reg(output), DecodedOperand::U8(level)],
            );
        }
        Ok(())
    }

    pub(super) fn cached_parent_environment(&self, level: u8) -> Option<u8> {
        (level == 0)
            .then_some(self.parent_environment_register)
            .flatten()
    }

    pub(super) fn compile_unary(
        &mut self,
        operator: UnaryOp,
        argument: &Expr,
    ) -> Result<u8, Error> {
        if operator == UnaryOp::Delete {
            return self.compile_delete(argument);
        }
        if operator == UnaryOp::TypeOf
            && let Expr::Ident(identifier) = argument
            && matches!(
                self.resolve_binding(identifier.sym.as_ref())?,
                BindingLocation::Global
            )
        {
            let value = self.alloc_register()?;
            self.emit("GetGlobalObject", vec![reg(value)]);
            self.emit_get_by_id(value, value, identifier.sym.as_ref(), false)?;
            self.emit("TypeOf", vec![reg(value), reg(value)]);
            return Ok(value);
        }
        let value = self.compile_expression(argument)?;
        let opcode = match operator {
            UnaryOp::Minus => "Negate",
            UnaryOp::Plus => "ToNumber",
            UnaryOp::Bang => "Not",
            UnaryOp::Tilde => "BitNot",
            UnaryOp::TypeOf => "TypeOf",
            UnaryOp::Void => {
                self.emit("LoadConstUndefined", vec![reg(value)]);
                return Ok(value);
            }
            UnaryOp::Delete => unreachable!("delete was handled before evaluating its operand"),
        };
        self.emit(opcode, vec![reg(value), reg(value)]);
        Ok(value)
    }

    pub(super) fn compile_delete(&mut self, argument: &Expr) -> Result<u8, Error> {
        if let Expr::Paren(parenthesized) = argument {
            return self.compile_delete(&parenthesized.expr);
        }
        let Expr::Member(member) = argument else {
            return Err(Error::Unsupported(
                "delete currently requires a property reference".into(),
            ));
        };
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                if self.version >= 98 {
                    let key = self.compile_string_value(property.sym.as_ref())?;
                    self.emit_delete_by_val(object, key);
                    self.release_register(key)?;
                } else {
                    let id = self.intern_identifier(property.sym.as_ref())?;
                    if let Ok(id) = u16::try_from(id) {
                        self.emit(
                            "DelById",
                            vec![reg(object), reg(object), DecodedOperand::U16(id)],
                        );
                    } else {
                        self.emit(
                            "DelByIdLong",
                            vec![reg(object), reg(object), DecodedOperand::U32(id)],
                        );
                    }
                }
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                self.emit_delete_by_val(object, key);
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties cannot be deleted".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn emit_delete_by_val(&mut self, object: u8, key: u8) {
        let mut operands = vec![reg(object), reg(object), reg(key)];
        if self.version >= 98 {
            operands.push(DecodedOperand::U8(u8::from(self.current_function_strict)));
        }
        self.emit("DelByVal", operands);
    }

    pub(super) fn compile_member_read(&mut self, member: &MemberExpr) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                self.emit_get_by_id(object, object, property.sym.as_ref(), false)?;
            }
            MemberProp::Computed(property) => {
                if let Expr::Lit(Lit::Str(name)) = &*property.expr
                    && let Some(name) = name.value.as_str()
                {
                    self.emit_get_by_id(object, object, name, false)?;
                } else {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(object), reg(object), reg(key)]);
                    self.release_register(key)?;
                }
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn compile_assignment(
        &mut self,
        target: &AssignTarget,
        value: &Expr,
    ) -> Result<u8, Error> {
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring assignment is not supported by native compilation yet".into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let value = self.compile_expression(value)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), value)?;
                Ok(value)
            }
            SimpleAssignTarget::Member(member) => self.compile_member_assignment(member, value),
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_assignment(&nested, value)
            }
            _ => Err(Error::Unsupported(
                "this assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    pub(super) fn compile_compound_assignment(
        &mut self,
        operator: AssignOp,
        target: &AssignTarget,
        right: &Expr,
    ) -> Result<u8, Error> {
        if matches!(
            operator,
            AssignOp::AndAssign | AssignOp::OrAssign | AssignOp::NullishAssign
        ) {
            return self.compile_logical_assignment(operator, target, right);
        }
        let binary = operator.to_update().ok_or_else(|| {
            Error::Unsupported(format!(
                "assignment operator `{operator}` is not supported by native compilation yet"
            ))
        })?;
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring compound assignment is not supported by native compilation yet"
                    .into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let current = self.compile_identifier(identifier.id.sym.as_ref())?;
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(binary, current, right)?;
                self.release_register(right)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), current)?;
                Ok(current)
            }
            SimpleAssignTarget::Member(member) => {
                self.compile_member_compound_assignment(member, binary, right)
            }
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_compound_assignment(operator, &nested, right)
            }
            _ => Err(Error::Unsupported(
                "this compound assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    pub(super) fn compile_logical_assignment(
        &mut self,
        operator: AssignOp,
        target: &AssignTarget,
        right: &Expr,
    ) -> Result<u8, Error> {
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring logical assignment is not supported by native compilation yet"
                    .into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let current = self.compile_identifier(identifier.id.sym.as_ref())?;
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), right)?;
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                Ok(current)
            }
            SimpleAssignTarget::Member(member) => {
                self.compile_member_logical_assignment(member, operator, right)
            }
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_logical_assignment(operator, &nested, right)
            }
            _ => Err(Error::Unsupported(
                "this logical assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    pub(super) fn compile_member_logical_assignment(
        &mut self,
        member: &MemberExpr,
        operator: AssignOp,
        right: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_put_by_id(object, right, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_put_by_val(object, key, right);
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property assignment is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn emit_logical_assignment_guard(
        &mut self,
        operator: AssignOp,
        current: u8,
        end: usize,
    ) -> Result<(), Error> {
        match operator {
            AssignOp::AndAssign => self.emit_branch("JmpFalseLong", end, Some(current)),
            AssignOp::OrAssign => self.emit_branch("JmpTrueLong", end, Some(current)),
            AssignOp::NullishAssign => {
                let assign = self.new_label();
                self.emit_branch("JmpUndefinedLong", assign, Some(current));
                let is_null = self.alloc_register()?;
                self.emit("LoadConstNull", vec![reg(is_null)]);
                self.emit("StrictEq", vec![reg(is_null), reg(current), reg(is_null)]);
                self.emit_branch("JmpFalseLong", end, Some(is_null));
                self.release_register(is_null)?;
                self.mark_label(assign)?;
            }
            _ => {
                return Err(Error::Bytecode(
                    "native compiler used a non-logical assignment guard".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn compile_member_compound_assignment(
        &mut self,
        member: &MemberExpr,
        operator: BinaryOp,
        right: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(operator, current, right)?;
                self.release_register(right)?;
                self.emit_put_by_id(object, current, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(operator, current, right)?;
                self.release_register(right)?;
                self.emit_put_by_val(object, key, current);
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property assignment is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn compile_update(
        &mut self,
        operator: UpdateOp,
        prefix: bool,
        argument: &Expr,
    ) -> Result<u8, Error> {
        let opcode = match operator {
            UpdateOp::PlusPlus => "Inc",
            UpdateOp::MinusMinus => "Dec",
        };
        match argument {
            Expr::Ident(identifier) => {
                let current = self.compile_identifier(identifier.sym.as_ref())?;
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_identifier_store(identifier.sym.as_ref(), updated)?;
                if prefix {
                    self.emit("Mov", vec![reg(current), reg(updated)]);
                }
                self.release_register(updated)?;
                Ok(current)
            }
            Expr::Member(member) => self.compile_member_update(member, opcode, prefix),
            Expr::Paren(paren) => self.compile_update(operator, prefix, &paren.expr),
            _ => Err(Error::Unsupported(
                "this update target is not supported by native compilation yet".into(),
            )),
        }
    }

    /// A postfix update evaluates to the old value converted to a number (or
    /// BigInt), so `null++` is 0. As in hermesc, the conversion happens once,
    /// before the increment.
    pub(super) fn emit_postfix_old_value(&mut self, current: u8, prefix: bool) {
        if !prefix {
            self.emit("ToNumeric", vec![reg(current), reg(current)]);
        }
    }

    pub(super) fn compile_member_update(
        &mut self,
        member: &MemberExpr,
        opcode: &str,
        prefix: bool,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_put_by_id(object, updated, property.sym.as_ref())?;
                self.emit(
                    "Mov",
                    vec![reg(object), reg(if prefix { updated } else { current })],
                );
                self.release_register(updated)?;
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_put_by_val(object, key, updated);
                self.emit(
                    "Mov",
                    vec![reg(object), reg(if prefix { updated } else { current })],
                );
                self.release_register(updated)?;
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property updates are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn compile_member_assignment(
        &mut self,
        member: &MemberExpr,
        value: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let value = self.compile_expression(value)?;
                let source = self.take_last_move(value).unwrap_or(value);
                self.emit_put_by_id(object, source, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(object), reg(source)]);
                self.release_register(value)?;
            }
            MemberProp::Computed(property) => {
                if let Expr::Lit(Lit::Str(name)) = &*property.expr
                    && let Some(name) = name.value.as_str()
                {
                    let value = self.compile_expression(value)?;
                    let source = self.take_last_move(value).unwrap_or(value);
                    self.emit_put_by_id(object, source, name)?;
                    self.emit("Mov", vec![reg(object), reg(source)]);
                    self.release_register(value)?;
                } else {
                    let key = self.compile_expression(&property.expr)?;
                    let value = self.compile_expression(value)?;
                    let source = self.take_last_move(value).unwrap_or(value);
                    self.emit_put_by_val(object, key, source);
                    self.emit("Mov", vec![reg(object), reg(source)]);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    pub(super) fn compile_call(
        &mut self,
        call: &swc_core::ecma::ast::CallExpr,
    ) -> Result<u8, Error> {
        let Callee::Expr(callee) = &call.callee else {
            return Err(Error::Unsupported(
                "super and import calls are not supported by native compilation yet".into(),
            ));
        };
        if matches!(&**callee, Expr::Ident(identifier) if identifier.sym == "eval") {
            return Err(Error::Unsupported(
                "direct eval is not supported by native compilation yet".into(),
            ));
        }

        let (result, function, this_value) = if let Expr::Member(member) = &**callee {
            let this_value = self.compile_expression(&member.obj)?;
            let function = self.alloc_register()?;
            match &member.prop {
                MemberProp::Ident(property) => {
                    self.emit_get_by_id(function, this_value, property.sym.as_ref(), false)?;
                }
                MemberProp::Computed(property) => {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(function), reg(this_value), reg(key)]);
                    self.release_register(key)?;
                }
                MemberProp::PrivateName(_) => {
                    return Err(Error::Unsupported(
                        "private method calls are not supported by native compilation yet".into(),
                    ));
                }
            }
            (this_value, function, this_value)
        } else {
            let function = self.compile_expression(callee)?;
            let this_value = self.alloc_register()?;
            self.emit("LoadConstUndefined", vec![reg(this_value)]);
            (function, function, this_value)
        };

        let requires_apply =
            call.args.iter().any(|argument| argument.spread.is_some()) || call.args.len() > 254;
        if requires_apply {
            let arguments = self.compile_spread_arguments(&call.args)?;
            let output = self.emit_builtin_call("apply", &[function, arguments, this_value])?;
            self.emit("Mov", vec![reg(result), reg(output)]);
            self.release_register(output)?;
            self.release_register(arguments)?;
            if function != result {
                self.release_register(function)?;
            } else {
                self.release_register(this_value)?;
            }
            return Ok(result);
        }

        let mut arguments = Vec::with_capacity(call.args.len());
        for argument in &call.args {
            arguments.push(self.compile_expression(&argument.expr)?);
        }
        self.emit_call_into(result, function, this_value, &arguments)?;
        while let Some(argument) = arguments.pop() {
            self.release_register(argument)?;
        }
        if function != result {
            self.release_register(function)?;
        } else {
            self.release_register(this_value)?;
        }
        Ok(result)
    }

    /// Call `function` with `this_value` and `arguments`, returning the result
    /// in a newly allocated register.
    pub(super) fn emit_call(
        &mut self,
        function: u8,
        this_value: u8,
        arguments: &[u8],
    ) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        self.emit_call_into(output, function, this_value, arguments)?;
        Ok(output)
    }

    pub(super) fn emit_call_into(
        &mut self,
        output: u8,
        function: u8,
        this_value: u8,
        arguments: &[u8],
    ) -> Result<(), Error> {
        let argument_count = u32::try_from(arguments.len() + 1)
            .map_err(|_| Error::Unsupported("too many call arguments".into()))?;
        self.max_call_arguments = self.max_call_arguments.max(
            u16::try_from(argument_count)
                .map_err(|_| Error::Unsupported("too many call arguments".into()))?,
        );
        if arguments.len() <= 3 {
            // Direct calls encode their inputs explicitly. Fold a consecutive
            // suffix of argument copies, then the receiver and callee copies.
            let mut argument_sources = arguments.to_vec();
            for source in argument_sources.iter_mut().rev() {
                *source = self.take_last_move(*source).unwrap_or(*source);
            }
            let this_value = self.take_last_move(this_value).unwrap_or(this_value);
            let function = self.take_last_move(function).unwrap_or(function);
            let mut operands = vec![reg(output), reg(function), reg(this_value)];
            operands.extend(argument_sources.into_iter().map(reg));
            let opcode = match arguments.len() {
                0 => "Call1",
                1 => "Call2",
                2 => "Call3",
                3 => "Call4",
                _ => unreachable!(),
            };
            self.emit(opcode, operands);
        } else {
            self.emit_frame_move(this_value, 0);
            for (index, argument) in arguments.iter().enumerate() {
                self.emit_frame_move(
                    *argument,
                    u16::try_from(index + 1)
                        .map_err(|_| Error::Unsupported("too many call arguments".into()))?,
                );
            }
            if let Ok(argument_count) = u8::try_from(argument_count) {
                self.emit(
                    "Call",
                    vec![
                        reg(output),
                        reg(function),
                        DecodedOperand::U8(argument_count),
                    ],
                );
            } else {
                self.emit(
                    "CallLong",
                    vec![
                        reg(output),
                        reg(function),
                        DecodedOperand::U32(argument_count),
                    ],
                );
            }
        }
        Ok(())
    }

    /// Compile a template literal as hermesc does: `HermesInternal.concat`
    /// called on the first string with the substitutions and the remaining
    /// non-empty strings, so each substitution is converted with ToString.
    pub(super) fn compile_template(&mut self, template: &Tpl) -> Result<u8, Error> {
        let cooked = |element: &TplElement| {
            element.cooked.clone().ok_or_else(|| {
                Error::Parse("invalid escape sequence in an untagged template literal".into())
            })
        };
        let (first, rest) = template
            .quasis
            .split_first()
            .ok_or_else(|| Error::Parse("template literal without strings".into()))?;
        let result = self.compile_wtf8_string_value(&cooked(first)?)?;
        if template.exprs.is_empty() {
            return Ok(result);
        }
        let mut arguments = Vec::with_capacity(template.exprs.len() * 2);
        for (substitution, element) in template.exprs.iter().zip(rest) {
            arguments.push(self.compile_expression(substitution)?);
            let string = cooked(element)?;
            if !string.is_empty() {
                arguments.push(self.compile_wtf8_string_value(&string)?);
            }
        }
        let concat = self.alloc_register()?;
        self.emit("GetGlobalObject", vec![reg(concat)]);
        self.emit_get_by_id(concat, concat, "HermesInternal", true)?;
        self.emit_get_by_id(concat, concat, "concat", false)?;
        let output = self.emit_call(concat, result, &arguments)?;
        self.emit("Mov", vec![reg(result), reg(output)]);
        self.release_register(output)?;
        self.release_register(concat)?;
        while let Some(argument) = arguments.pop() {
            self.release_register(argument)?;
        }
        Ok(result)
    }

    /// Compile a tagged template as hermesc does. The getTemplateObject
    /// builtin builds the frozen strings array, cached by an id that hermesc
    /// shares between templates with the same raw strings. It runs before the
    /// substitutions and the tag, as in hermesc.
    pub(super) fn compile_tagged_template(&mut self, tagged: &TaggedTpl) -> Result<u8, Error> {
        let template = &tagged.tpl;
        // The raw value keeps the source's line terminators; the template
        // raw value normalises CR and CRLF to LF.
        let raws = template
            .quasis
            .iter()
            .map(|element| element.raw.replace("\r\n", "\n").replace('\r', "\n"))
            .collect::<Vec<_>>();
        let next_id = u32::try_from(self.template_object_ids.len())
            .map_err(|_| Error::Unsupported("too many tagged templates".into()))?;
        let id = *self
            .template_object_ids
            .entry(raws.clone())
            .or_insert(next_id);
        let dup = template.quasis.iter().zip(&raws).all(|(element, raw)| {
            element.cooked.as_ref().and_then(|cooked| cooked.as_str()) == Some(raw.as_str())
        });

        let result = self.alloc_register()?;
        let mut strings = Vec::with_capacity(raws.len() * 2 + 2);
        let id_register = self.alloc_register()?;
        self.emit_number(id_register, f64::from(id));
        strings.push(id_register);
        let dup_register = self.alloc_register()?;
        self.emit(
            if dup {
                "LoadConstTrue"
            } else {
                "LoadConstFalse"
            },
            vec![reg(dup_register)],
        );
        strings.push(dup_register);
        for raw in &raws {
            strings.push(self.compile_string_value(raw)?);
        }
        if !dup {
            for element in &template.quasis {
                strings.push(match &element.cooked {
                    Some(cooked) => self.compile_wtf8_string_value(cooked)?,
                    None => {
                        let undefined = self.alloc_register()?;
                        self.emit("LoadConstUndefined", vec![reg(undefined)]);
                        undefined
                    }
                });
            }
        }
        let object = self.emit_builtin_call("getTemplateObject", &strings)?;
        self.emit("Mov", vec![reg(result), reg(object)]);
        self.release_register(object)?;
        while let Some(string) = strings.pop() {
            self.release_register(string)?;
        }

        let mut arguments = vec![result];
        for substitution in &template.exprs {
            arguments.push(self.compile_expression(substitution)?);
        }
        let (function, this_value) = if let Expr::Member(member) = &*tagged.tag {
            let this_value = self.compile_expression(&member.obj)?;
            let function = self.alloc_register()?;
            match &member.prop {
                MemberProp::Ident(property) => {
                    self.emit_get_by_id(function, this_value, property.sym.as_ref(), false)?;
                }
                MemberProp::Computed(property) => {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(function), reg(this_value), reg(key)]);
                    self.release_register(key)?;
                }
                MemberProp::PrivateName(_) => {
                    return Err(Error::Unsupported(
                        "private method tags are not supported by native compilation yet".into(),
                    ));
                }
            }
            (function, this_value)
        } else {
            let function = self.compile_expression(&tagged.tag)?;
            let this_value = self.alloc_register()?;
            self.emit("LoadConstUndefined", vec![reg(this_value)]);
            (function, this_value)
        };
        let output = self.emit_call(function, this_value, &arguments)?;
        self.emit("Mov", vec![reg(result), reg(output)]);
        self.release_register(output)?;
        // The member form allocated `this` first.
        if function > this_value {
            self.release_register(function)?;
            self.release_register(this_value)?;
        } else {
            self.release_register(this_value)?;
            self.release_register(function)?;
        }
        while arguments.len() > 1 {
            self.release_register(arguments.pop().unwrap())?;
        }
        Ok(result)
    }

    pub(super) fn emit_create_this(&mut self, receiver: u8, constructor: u8) -> Result<(), Error> {
        if self.version >= 98 {
            let cache = self.alloc_cache()?;
            self.emit(
                "CreateThisForNew",
                vec![reg(receiver), reg(constructor), DecodedOperand::U8(cache)],
            );
        } else {
            self.emit_get_by_id(receiver, constructor, "prototype", false)?;
            self.emit(
                "CreateThis",
                vec![reg(receiver), reg(receiver), reg(constructor)],
            );
        }
        Ok(())
    }

    pub(super) fn compile_new(
        &mut self,
        expression: &swc_core::ecma::ast::NewExpr,
    ) -> Result<u8, Error> {
        let arguments = expression.args.as_deref().unwrap_or_default();
        let requires_apply =
            arguments.iter().any(|argument| argument.spread.is_some()) || arguments.len() > 254;
        if requires_apply {
            let constructor = self.compile_expression(&expression.callee)?;
            let arguments = self.compile_spread_arguments(arguments)?;
            let output = self.emit_builtin_call("apply", &[constructor, arguments])?;
            self.emit("Mov", vec![reg(constructor), reg(output)]);
            self.release_register(output)?;
            self.release_register(arguments)?;
            return Ok(constructor);
        }
        let argument_count = u8::try_from(arguments.len() + 1).map_err(|_| {
            Error::Unsupported("constructors with more than 254 arguments are not supported".into())
        })?;
        self.max_call_arguments = self.max_call_arguments.max(u16::from(argument_count));

        let constructor = self.compile_expression(&expression.callee)?;
        let receiver = self.alloc_register()?;
        self.emit_create_this(receiver, constructor)?;

        let mut values = Vec::with_capacity(arguments.len());
        for argument in arguments {
            values.push(self.compile_expression(&argument.expr)?);
        }
        self.emit_frame_move(receiver, 0);
        for (index, value) in values.iter().enumerate() {
            self.emit_frame_move(
                *value,
                u16::try_from(index + 1).expect("constructor argument count fits u16"),
            );
        }

        let raw_result = self.alloc_register()?;
        self.emit(
            "Construct",
            vec![
                reg(raw_result),
                reg(constructor),
                DecodedOperand::U8(argument_count),
            ],
        );
        self.emit(
            "SelectObject",
            vec![reg(constructor), reg(receiver), reg(raw_result)],
        );
        self.release_register(raw_result)?;
        while let Some(value) = values.pop() {
            self.release_register(value)?;
        }
        self.release_register(receiver)?;
        Ok(constructor)
    }

    pub(super) fn compile_spread_arguments(
        &mut self,
        arguments: &[swc_core::ecma::ast::ExprOrSpread],
    ) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        self.emit("NewArray", vec![reg(output), DecodedOperand::U16(0)]);
        let next_index = self.alloc_register()?;
        self.emit("LoadConstZero", vec![reg(next_index)]);
        for argument in arguments {
            let value = self.compile_expression(&argument.expr)?;
            if argument.spread.is_some() {
                let updated =
                    self.emit_builtin_call("arraySpread", &[output, value, next_index])?;
                self.emit("Mov", vec![reg(next_index), reg(updated)]);
                self.release_register(updated)?;
            } else {
                self.emit_define_own(output, value, next_index);
                self.emit("Inc", vec![reg(next_index), reg(next_index)]);
            }
            self.release_register(value)?;
        }
        self.release_register(next_index)?;
        Ok(output)
    }

    pub(super) fn emit_get_by_id(
        &mut self,
        output: u8,
        object: u8,
        name: &str,
        checked: bool,
    ) -> Result<(), Error> {
        let object = if output == object {
            // The read overwrites the copy, so its destination cannot have a
            // later use as the original object.
            self.take_last_move(object).unwrap_or(object)
        } else {
            object
        };
        let id = self.intern_identifier(name)?;
        let cache = self.alloc_cache()?;
        let (short, long) = if checked {
            ("TryGetById", "TryGetByIdLong")
        } else {
            ("GetById", "GetByIdLong")
        };
        if !checked && let Ok(id) = u8::try_from(id) {
            self.emit(
                "GetByIdShort",
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U8(id),
                ],
            );
        } else if let Ok(id) = u16::try_from(id) {
            self.emit(
                short,
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U16(id),
                ],
            );
        } else {
            self.emit(
                long,
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U32(id),
                ],
            );
        }
        Ok(())
    }

    pub(super) fn strict_or_loose_opcode(&self, base: &str) -> String {
        if self.version < 98 {
            return base.into();
        }
        let mode = if self.current_function_strict {
            "Strict"
        } else {
            "Loose"
        };
        format!("{base}{mode}")
    }

    pub(super) fn emit_put_by_id(
        &mut self,
        object: u8,
        value: u8,
        name: &str,
    ) -> Result<(), Error> {
        let id = self.intern_identifier(name)?;
        let cache = self.alloc_cache()?;
        let opcode = self.strict_or_loose_opcode("PutById");
        if let Ok(id) = u16::try_from(id) {
            self.emit(
                &opcode,
                vec![
                    reg(object),
                    reg(value),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U16(id),
                ],
            );
        } else {
            self.emit(
                &format!("{opcode}Long"),
                vec![
                    reg(object),
                    reg(value),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U32(id),
                ],
            );
        }
        Ok(())
    }

    pub(super) fn emit_put_by_val(&mut self, object: u8, key: u8, value: u8) {
        let opcode = self.strict_or_loose_opcode("PutByVal");
        self.emit(&opcode, vec![reg(object), reg(key), reg(value)]);
    }

    pub(super) fn emit_load_string(&mut self, output: u8, id: u32) {
        if let Ok(id) = u16::try_from(id) {
            self.emit(
                "LoadConstString",
                vec![reg(output), DecodedOperand::U16(id)],
            );
        } else {
            self.emit(
                "LoadConstStringLongIndex",
                vec![reg(output), DecodedOperand::U32(id)],
            );
        }
    }

    /// Compile a regex literal into the module's regexp table, sharing one
    /// entry between identical literals as hermesc does, and return the
    /// pattern string, flags string and regexp ids for `CreateRegExp`.
    pub(super) fn reg_exp_operands(
        &mut self,
        pattern: &str,
        flags: &str,
    ) -> Result<[u32; 3], Error> {
        let key = (pattern.to_owned(), flags.to_owned());
        let id = match self.reg_exp_ids.get(&key) {
            Some(id) => *id,
            None => {
                let compiled = mercury_regex::compile_str(pattern, flags).map_err(|error| {
                    Error::Parse(format!(
                        "invalid regular expression /{pattern}/{flags}: {error}"
                    ))
                })?;
                let id = u32::try_from(self.reg_exps.len())
                    .map_err(|_| Error::Unsupported("too many regular expressions".into()))?;
                self.reg_exps.push(compiled);
                self.reg_exp_ids.insert(key, id);
                id
            }
        };
        let pattern = self.intern(pattern.into(), StringKind::String)?;
        let flags = self.intern(flags.into(), StringKind::String)?;
        Ok([pattern, flags, id])
    }

    /// Named groups aren't in regex bytecode: like hermesc, pass the new
    /// RegExp a `{name: groupNumber}` object through `initRegexNamedGroups`.
    pub(super) fn emit_regex_group_names(&mut self, regex: u8, id: u32) -> Result<(), Error> {
        let names = self.reg_exps[id as usize].group_names.clone();
        if names.is_empty() {
            return Ok(());
        }
        let groups = self.alloc_register()?;
        self.emit("NewObject", vec![reg(groups)]);
        for (name, number) in names {
            let name = match String::from_utf16(&name) {
                Ok(name) => HbcString::from(name),
                Err(_) => HbcString::Utf16(name),
            };
            let key = self.compile_hbc_string_value(name)?;
            let value = self.alloc_register()?;
            self.emit_number(value, f64::from(number));
            self.emit_define_own(groups, value, key);
            self.release_register(value)?;
            self.release_register(key)?;
        }
        let result = self.emit_builtin_call("initRegexNamedGroups", &[regex, groups])?;
        self.release_register(result)?;
        self.release_register(groups)
    }
}

fn is_proto_setter_name(name: &PropName) -> bool {
    match name {
        PropName::Ident(identifier) => identifier.sym == "__proto__",
        PropName::Str(string) => string.value.as_str() == Some("__proto__"),
        _ => false,
    }
}

fn property_function_name(name: &PropName, prefix: &str) -> String {
    let value = match name {
        PropName::Ident(identifier) => identifier.sym.to_string(),
        PropName::Str(string) => match string.value.as_str() {
            Some(value) => value.to_owned(),
            None => return String::new(),
        },
        PropName::Num(number) if number.value == 0.0 => "0".into(),
        PropName::Num(number) => number.value.to_string(),
        PropName::BigInt(value) => value.value.to_string(),
        PropName::Computed(_) => return String::new(),
    };
    format!("{prefix}{value}")
}

fn binary_opcode(operator: BinaryOp) -> Option<&'static str> {
    Some(match operator {
        BinaryOp::EqEq => "Eq",
        BinaryOp::NotEq => "Neq",
        BinaryOp::EqEqEq => "StrictEq",
        BinaryOp::NotEqEq => "StrictNeq",
        BinaryOp::Lt => "Less",
        BinaryOp::LtEq => "LessEq",
        BinaryOp::Gt => "Greater",
        BinaryOp::GtEq => "GreaterEq",
        BinaryOp::LShift => "LShift",
        BinaryOp::RShift => "RShift",
        BinaryOp::ZeroFillRShift => "URshift",
        BinaryOp::Add => "Add",
        BinaryOp::Sub => "Sub",
        BinaryOp::Mul => "Mul",
        BinaryOp::Div => "Div",
        BinaryOp::Mod => "Mod",
        BinaryOp::BitOr => "BitOr",
        BinaryOp::BitXor => "BitXor",
        BinaryOp::BitAnd => "BitAnd",
        BinaryOp::In => "IsIn",
        BinaryOp::InstanceOf => "InstanceOf",
        BinaryOp::LogicalOr
        | BinaryOp::LogicalAnd
        | BinaryOp::Exp
        | BinaryOp::NullishCoalescing => return None,
    })
}

fn unsupported_expression(expression: &Expr) -> Error {
    Error::Unsupported(format!(
        "{} expressions are not supported by native compilation yet",
        match expression {
            Expr::This(_) => "this",
            Expr::Array(_) => "array",
            Expr::Object(_) => "object",
            Expr::Fn(_) => "function",
            Expr::Arrow(_) => "arrow function",
            Expr::Class(_) => "class",
            Expr::Cond(_) => "invalid conditional",
            Expr::New(_) => "new",
            Expr::Update(_) => "update",
            Expr::Yield(_) => "yield",
            Expr::Await(_) => "await",
            _ => "this",
        }
    ))
}
