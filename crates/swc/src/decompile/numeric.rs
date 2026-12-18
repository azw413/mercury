//! Numeric coercion, arithmetic, typed-memory, and unary opcode lowering.
//!
//! These opcodes share the runtime numeric helpers and mostly produce a value in
//! their output register. Keeping them together separates machine-level numeric
//! semantics from object, property, call, and control reconstruction.

use super::*;

impl Lower<'_> {
    pub(super) fn numeric_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        let name = op.name.as_str();
        if !matches!(
            name,
            "CoerceThisNS"
                | "Inc"
                | "Dec"
                | "ToNumber"
                | "ToNumeric"
                | "ToInt32"
                | "AddEmptyString"
                | "Add32"
                | "Sub32"
                | "Mul32"
                | "Divi32"
                | "Divu32"
                | "Loadi8"
                | "Loadu8"
                | "Loadi16"
                | "Loadu16"
                | "Loadi32"
                | "Loadu32"
                | "Store8"
                | "Store16"
                | "Store32"
                | "Not"
                | "Negate"
                | "BitNot"
                | "TypeOf"
        ) && binary_op(name).is_none()
        {
            return None;
        }
        Some(self.lower_numeric_instruction(f, op))
    }

    fn lower_numeric_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "CoerceThisNS" => b::call(b::id("_coerce_this"), vec![r(1)?]),
            "Inc" => b::call(b::id("_increment"), vec![r(1)?]),
            "Dec" => b::call(b::id("_decrement"), vec![r(1)?]),
            "ToNumber" => b::unary(UnaryOp::Plus, r(1)?),
            "ToNumeric" => b::call(b::id("_to_numeric"), vec![r(1)?]),
            "ToInt32" => b::binary(BinaryOp::BitOr, r(1)?, b::number(0.0)),
            "AddEmptyString" => b::binary(BinaryOp::Add, b::string(""), r(1)?),
            "Add32" => b::call(b::id("_add32"), vec![r(1)?, r(2)?]),
            "Sub32" => b::call(b::id("_sub32"), vec![r(1)?, r(2)?]),
            "Mul32" => b::call(b::id("_mul32"), vec![r(1)?, r(2)?]),
            "Divi32" => b::call(b::id("_divi32"), vec![r(1)?, r(2)?]),
            "Divu32" => b::call(b::id("_divu32"), vec![r(1)?, r(2)?]),
            "Loadi8" => b::call(b::id("_load_i8"), vec![r(1)?, r(2)?]),
            "Loadu8" => b::call(b::id("_load_u8"), vec![r(1)?, r(2)?]),
            "Loadi16" => b::call(b::id("_load_i16"), vec![r(1)?, r(2)?]),
            "Loadu16" => b::call(b::id("_load_u16"), vec![r(1)?, r(2)?]),
            "Loadi32" => b::call(b::id("_load_i32"), vec![r(1)?, r(2)?]),
            "Loadu32" => b::call(b::id("_load_u32"), vec![r(1)?, r(2)?]),
            "Store8" | "Store16" | "Store32" => {
                let helper = match op.name.as_str() {
                    "Store8" => "_store8",
                    "Store16" => "_store16",
                    "Store32" => "_store32",
                    _ => unreachable!(),
                };
                return Ok(vec![b::expr(b::call(
                    b::id(helper),
                    vec![r(0)?, r(1)?, r(2)?],
                ))]);
            }
            name if binary_op(name).is_some() => b::binary(binary_op(name).unwrap(), r(1)?, r(2)?),
            "Not" => b::unary(UnaryOp::Bang, r(1)?),
            "Negate" => b::unary(UnaryOp::Minus, r(1)?),
            "BitNot" => b::unary(UnaryOp::Tilde, r(1)?),
            "TypeOf" => b::unary(UnaryOp::TypeOf, r(1)?),
            _ => unreachable!("numeric opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
