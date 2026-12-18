//! Argument-object, iterator, constructor-frame, and generator opcode lowering.
//!
//! These opcodes reconstruct state crossing an execution-frame boundary:
//! reified arguments, iterator completion steps, constructor object selection,
//! and generator suspension or resumption.

use super::*;

impl Lower<'_> {
    pub(super) fn frame_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "ReifyArguments"
                | "ReifyArgumentsStrict"
                | "ReifyArgumentsLoose"
                | "GetArgumentsPropByVal"
                | "GetArgumentsPropByValStrict"
                | "GetArgumentsPropByValLoose"
                | "GetArgumentsLength"
                | "IteratorBegin"
                | "IteratorNext"
                | "IteratorClose"
                | "CreateGenerator"
                | "CreateGeneratorLongIndex"
                | "CreateThis"
                | "CreateThisForNew"
                | "CreateThisForSuper"
                | "SelectObject"
                | "StartGenerator"
                | "CompleteGenerator"
                | "ResumeGenerator"
                | "SaveGenerator"
                | "SaveGeneratorLong"
        ) {
            return None;
        }
        Some(self.lower_frame_instruction(f, op, resumable))
    }

    fn lower_frame_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "ReifyArguments" | "ReifyArgumentsStrict" | "ReifyArgumentsLoose" => {
                if resumable {
                    b::id("_args")
                } else {
                    b::id("arguments")
                }
            }
            "GetArgumentsPropByVal"
            | "GetArgumentsPropByValStrict"
            | "GetArgumentsPropByValLoose" => b::member(
                if resumable {
                    b::id("_args")
                } else {
                    b::id("arguments")
                },
                r(1)?,
            ),
            "GetArgumentsLength" => b::member(
                if resumable {
                    b::id("_args")
                } else {
                    b::id("arguments")
                },
                b::string("length"),
            ),
            "IteratorBegin" => {
                return Ok(vec![
                    b::assign(
                        b::id("_iteration_result"),
                        b::call(b::id("_iterator_begin"), vec![r(1)?]),
                    ),
                    b::assign(r(0)?, b::member(b::id("_iteration_result"), b::number(0.0))),
                    b::assign(r(1)?, b::member(b::id("_iteration_result"), b::number(1.0))),
                ]);
            }
            "IteratorNext" => {
                return Ok(vec![
                    b::assign(
                        b::id("_iteration_result"),
                        b::call(b::id("_iterator_next"), vec![r(1)?, r(2)?]),
                    ),
                    b::assign(r(1)?, b::member(b::id("_iteration_result"), b::number(1.0))),
                    b::assign(r(0)?, b::member(b::id("_iteration_result"), b::number(0.0))),
                ]);
            }
            "IteratorClose" => {
                let ignore_inner = match uint(op, 1)? {
                    0 => false,
                    1 => true,
                    _ => return Err(unsupported(f, op, "invalid ignore-inner-exception flag")),
                };
                return Ok(vec![b::expr(b::call(
                    b::id("_iterator_close"),
                    vec![r(0)?, b::boolean(ignore_inner)],
                ))]);
            }
            "CreateGenerator" | "CreateGeneratorLongIndex" => {
                let target = uint(op, 2)?;
                if target as usize >= self.raw.functions.len() {
                    return Err(Error::Bytecode("invalid generator target".into()));
                }
                let mut arguments = vec![
                    b::call(
                        b::member(b::id("_make"), b::number(f64::from(target))),
                        vec![r(1)?],
                    ),
                    if resumable { b::id("_this") } else { b::this() },
                    if resumable {
                        b::id("_args")
                    } else {
                        b::id("arguments")
                    },
                ];
                if self.generator_closures.contains(&f.function_index) {
                    arguments.push(b::id("_callee"));
                }
                if self.version == 98 {
                    if !self.generator_closures.contains(&f.function_index) {
                        arguments.push(b::undefined());
                    }
                    arguments.push(b::boolean(true));
                }
                b::call(b::id("_generator"), arguments)
            }
            "CreateThis" => b::call(b::id("_create_this"), vec![r(1)?]),
            "CreateThisForNew" => b::call(b::id("_create_this_for_new"), vec![r(1)?]),
            "CreateThisForSuper" => b::call(
                b::id("_create_this"),
                vec![b::member(r(2)?, b::string("prototype"))],
            ),
            "SelectObject" => b::call(b::id("_select_object"), vec![r(1)?, r(2)?]),
            "StartGenerator" | "CompleteGenerator" => return Ok(vec![]),
            "ResumeGenerator" => {
                if !resumable {
                    return Err(unsupported(f, op, "resume outside a resumable function"));
                }
                return Ok(vec![
                    Stmt::If(IfStmt {
                        span: DUMMY_SP,
                        test: b::binary(BinaryOp::EqEqEq, b::id("_action"), b::string("throw")),
                        cons: Box::new(Stmt::Throw(ThrowStmt {
                            span: DUMMY_SP,
                            arg: b::id("_resume"),
                        })),
                        alt: None,
                    }),
                    b::assign(r(0)?, b::id("_resume")),
                    b::assign(
                        r(1)?,
                        b::binary(BinaryOp::EqEqEq, b::id("_action"), b::string("return")),
                    ),
                ]);
            }
            "SaveGenerator" | "SaveGeneratorLong" => {
                if !resumable {
                    return Err(unsupported(f, op, "save outside a resumable function"));
                }
                return Ok(vec![
                    set_pc(cfg::relative_target(op, 0)?),
                    b::assign(b::id("_suspended"), b::boolean(true)),
                ]);
            }
            // Array literals create intrinsic arrays without consulting a
            // replaceable global Array constructor.
            _ => unreachable!("frame opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
