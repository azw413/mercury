//! Parameter, receiver, constant, regex, move, and catch-value lowering.
//!
//! These opcodes introduce ordinary JavaScript values into registers. Grouping
//! them keeps frame parameter conventions and literal reconstruction separate
//! from control flow, properties, and object construction.

use super::*;

impl Lower<'_> {
    pub(super) fn value_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
        uses_arguments: bool,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "LoadParam"
                | "LoadParamLong"
                | "LoadThisNS"
                | "LoadConstZero"
                | "LoadConstUInt8"
                | "LoadConstInt"
                | "LoadConstDouble"
                | "LoadConstBigInt"
                | "LoadConstBigIntLongIndex"
                | "LoadConstTrue"
                | "LoadConstFalse"
                | "LoadConstEmpty"
                | "LoadConstUndefined"
                | "LoadConstNull"
                | "LoadConstString"
                | "LoadConstStringLongIndex"
                | "CreateRegExp"
                | "Mov"
                | "MovLong"
                | "Catch"
        ) {
            return None;
        }
        Some(self.lower_value_instruction(f, op, resumable, uses_arguments))
    }

    fn lower_value_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
        uses_arguments: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "LoadParam" | "LoadParamLong" => {
                let index = uint(op, 1)?;
                if index == 0 {
                    if resumable { b::id("_this") } else { b::this() }
                } else if resumable && self.version == 98 {
                    match index {
                        1 => b::id("_action"),
                        2 => b::id("_resume"),
                        _ => return Err(unsupported(f, op, "invalid generator resume parameter")),
                    }
                } else if self.arrow_functions[f.function_index] {
                    b::id(&format!("_a{index}"))
                } else {
                    b::member(
                        if uses_arguments {
                            b::id("_param_args")
                        } else if resumable {
                            b::id("_args")
                        } else {
                            b::id("arguments")
                        },
                        b::number(f64::from(index - 1)),
                    )
                }
            }
            "LoadThisNS" => {
                if resumable {
                    b::id("_this")
                } else {
                    b::this()
                }
            }
            "LoadConstZero" => b::number(0.0),
            "LoadConstUInt8" => b::number(f64::from(uint(op, 1)?)),
            "LoadConstInt" => match op.operands.get(1) {
                Some(RawOperand::I32(v)) => b::number(f64::from(*v)),
                _ => return Err(Error::Bytecode("invalid integer".into())),
            },
            "LoadConstDouble" => match op.operands.get(1) {
                Some(RawOperand::F64(value)) => double(*value),
                _ => return Err(Error::Bytecode("invalid double".into())),
            },
            "LoadConstBigInt" | "LoadConstBigIntLongIndex" => b::call(
                b::id("_bigint"),
                vec![b::string(&self.big_int(uint(op, 1)?)?)],
            ),
            "LoadConstTrue" => b::boolean(true),
            "LoadConstFalse" => b::boolean(false),
            "LoadConstEmpty" => b::id("_empty"),
            "LoadConstUndefined" => b::undefined(),
            "LoadConstNull" => b::null(),
            "LoadConstString" | "LoadConstStringLongIndex" => {
                b::wtf8_string(self.string(uint(op, 1)?)?)
            }
            "CreateRegExp" => {
                let regexp_id = uint(op, 3)? as usize;
                if regexp_id >= self.container.reg_exp_entries.len() {
                    return Err(unsupported(f, op, "invalid regexp table index"));
                }
                b::new(
                    b::id("_regexp"),
                    vec![
                        b::wtf8_string(self.string(uint(op, 1)?)?),
                        b::wtf8_string(self.string(uint(op, 2)?)?),
                    ],
                )
            }
            "Mov" | "MovLong" => r(1)?,
            "Catch" => b::id("_thrown"),
            _ => unreachable!("value opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
