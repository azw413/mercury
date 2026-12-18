//! Control transfer, initialization checks, and metadata opcode lowering.
//!
//! These opcodes either transfer control, enforce initialization/global-object
//! invariants, or carry no runtime value reconstruction. Keeping them together
//! leaves the central dispatcher as family routing plus the unsupported fallback.

use super::*;

impl Lower<'_> {
    pub(super) fn control_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "DeclareGlobalVar"
                | "ThrowIfHasRestrictedGlobalProperty"
                | "ThrowIfEmpty"
                | "ThrowIfThisInitialized"
                | "Ret"
                | "Throw"
                | "Unreachable"
                | "Debugger"
                | "AsyncBreakCheck"
                | "ProfilePoint"
        ) {
            return None;
        }
        Some(self.lower_control_instruction(f, op, resumable))
    }

    fn lower_control_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        resumable: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        match op.name.as_str() {
            "DeclareGlobalVar" => Ok(vec![]),
            "ThrowIfHasRestrictedGlobalProperty" => Ok(vec![b::expr(b::call(
                b::id("_throw_if_restricted_global"),
                vec![b::wtf8_string(self.string(uint(op, 0)?)?)],
            ))]),
            "ThrowIfEmpty" => Ok(vec![
                Stmt::If(IfStmt {
                    span: DUMMY_SP,
                    test: b::binary(BinaryOp::EqEqEq, r(1)?, b::id("_empty")),
                    cons: Box::new(Stmt::Throw(ThrowStmt {
                        span: DUMMY_SP,
                        arg: b::new(
                            b::member(b::id("_g"), b::string("ReferenceError")),
                            vec![b::string("accessing an uninitialized variable")],
                        ),
                    })),
                    alt: None,
                }),
                b::assign(r(0)?, r(1)?),
            ]),
            "ThrowIfThisInitialized" => Ok(vec![Stmt::If(IfStmt {
                span: DUMMY_SP,
                test: b::binary(BinaryOp::NotEqEq, r(0)?, b::id("_empty")),
                cons: Box::new(Stmt::Throw(ThrowStmt {
                    span: DUMMY_SP,
                    arg: b::new(
                        b::member(b::id("_g"), b::string("ReferenceError")),
                        vec![b::string("this has already been initialized")],
                    ),
                })),
                alt: None,
            })]),
            "Ret" if resumable && self.version == 96 => Ok(vec![Stmt::If(IfStmt {
                span: DUMMY_SP,
                test: b::id("_suspended"),
                cons: Box::new(Stmt::Block(b::block(vec![
                    b::assign(b::id("_suspended"), b::boolean(false)),
                    Stmt::If(IfStmt {
                        span: DUMMY_SP,
                        test: b::id("_delegated"),
                        cons: Box::new(Stmt::Block(b::block(vec![
                            b::assign(b::id("_delegated"), b::boolean(false)),
                            b::ret(r(0)?),
                        ]))),
                        alt: None,
                    }),
                    b::ret(iterator_result(*r(0)?, false)),
                ]))),
                alt: Some(Box::new(b::ret(iterator_result(*r(0)?, true)))),
            })]),
            "Ret" => Ok(vec![b::ret(r(0)?)]),
            "Throw" => Ok(vec![Stmt::Throw(ThrowStmt {
                span: DUMMY_SP,
                arg: r(0)?,
            })]),
            "Unreachable" => Ok(vec![Stmt::Throw(ThrowStmt {
                span: DUMMY_SP,
                arg: b::id("_unreachable"),
            })]),
            "Debugger" => Ok(vec![Stmt::Debugger(DebuggerStmt { span: DUMMY_SP })]),
            "AsyncBreakCheck" => Ok(vec![]),
            "ProfilePoint" => {
                uint(op, 0)?;
                Ok(vec![])
            }
            _ => unreachable!("control opcode predicate and lowering diverged"),
        }
    }
}
