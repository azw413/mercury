//! Property access, mutation, deletion, and enumeration opcode lowering.
//!
//! This family covers ordinary and receiver-sensitive property operations,
//! strict/loose writes, private membership, deletion, and for-in enumeration
//! state. Own-property object construction remains in `objects.rs`.

use super::*;

impl Lower<'_> {
    pub(super) fn property_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        deferred_constructor_prototype: bool,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "PutById"
                | "PutByIdLong"
                | "PutByIdLoose"
                | "PutByIdLooseLong"
                | "PutByIdStrict"
                | "PutByIdStrictLong"
                | "TryPutById"
                | "TryPutByIdLong"
                | "TryPutByIdLoose"
                | "TryPutByIdLooseLong"
                | "TryPutByIdStrict"
                | "TryPutByIdStrictLong"
                | "GetById"
                | "GetByIdShort"
                | "GetByIdLong"
                | "TryGetById"
                | "TryGetByIdLong"
                | "GetByVal"
                | "FastArrayLoad"
                | "GetOwnPrivateBySym"
                | "PrivateIsIn"
                | "GetByIndex"
                | "GetByIdWithReceiverLong"
                | "GetByValWithReceiver"
                | "GetPNameList"
                | "GetNextPName"
                | "DelById"
                | "DelByIdLong"
                | "DelByVal"
                | "PutByVal"
                | "PutByValLoose"
                | "PutByValStrict"
                | "FastArrayStore"
                | "PutOwnPrivateBySym"
                | "PutByValWithReceiver"
        ) {
            return None;
        }
        Some(self.lower_property_instruction(f, op, deferred_constructor_prototype))
    }

    fn lower_property_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        deferred_constructor_prototype: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "PutById" | "PutByIdLong" | "PutByIdLoose" | "PutByIdLooseLong" | "PutByIdStrict"
            | "PutByIdStrictLong" => {
                return Ok(vec![b::assign(
                    b::member(r(0)?, b::wtf8_string(self.string(uint(op, 3)?)?)),
                    r(1)?,
                )]);
            }
            "TryPutById"
            | "TryPutByIdLong"
            | "TryPutByIdLoose"
            | "TryPutByIdLooseLong"
            | "TryPutByIdStrict"
            | "TryPutByIdStrictLong" => {
                let key = self.string(uint(op, 3)?)?;
                return Ok(vec![
                    Stmt::If(IfStmt {
                        span: DUMMY_SP,
                        test: b::unary(
                            UnaryOp::Bang,
                            b::binary(BinaryOp::In, b::wtf8_string(key.clone()), r(0)?),
                        ),
                        cons: Box::new(Stmt::Throw(ThrowStmt {
                            span: DUMMY_SP,
                            arg: b::new(
                                b::member(b::id("_g"), b::string("ReferenceError")),
                                vec![if self.version == 98 {
                                    b::binary(
                                        BinaryOp::Add,
                                        b::binary(
                                            BinaryOp::Add,
                                            b::string("Property '"),
                                            b::wtf8_string(key.clone()),
                                        ),
                                        b::string("' doesn't exist"),
                                    )
                                } else {
                                    b::binary(
                                        BinaryOp::Add,
                                        b::wtf8_string(key.clone()),
                                        b::string(" is not defined"),
                                    )
                                }],
                            ),
                        })),
                        alt: None,
                    }),
                    b::assign(b::member(r(0)?, b::wtf8_string(key)), r(1)?),
                ]);
            }
            "GetById" | "GetByIdShort" | "GetByIdLong" | "TryGetById" | "TryGetByIdLong" => {
                let key = self.string(uint(op, 3)?)?;
                let value = if deferred_constructor_prototype {
                    b::call(b::id("_constructor_prototype"), vec![r(1)?])
                } else {
                    b::member(r(1)?, b::wtf8_string(key.clone()))
                };
                if op.name.starts_with("Try") {
                    return Ok(vec![
                        Stmt::If(IfStmt {
                            span: DUMMY_SP,
                            test: b::unary(
                                UnaryOp::Bang,
                                b::binary(BinaryOp::In, b::wtf8_string(key.clone()), r(1)?),
                            ),
                            cons: Box::new(Stmt::Throw(ThrowStmt {
                                span: DUMMY_SP,
                                arg: Box::new(Expr::New(NewExpr {
                                    span: DUMMY_SP,
                                    ctxt: Default::default(),
                                    callee: b::member(b::id("_g"), b::string("ReferenceError")),
                                    args: Some(vec![ExprOrSpread {
                                        spread: None,
                                        expr: if self.version == 98 {
                                            b::binary(
                                                BinaryOp::Add,
                                                b::binary(
                                                    BinaryOp::Add,
                                                    b::string("Property '"),
                                                    b::wtf8_string(key),
                                                ),
                                                b::string("' doesn't exist"),
                                            )
                                        } else {
                                            b::binary(
                                                BinaryOp::Add,
                                                b::wtf8_string(key),
                                                b::string(" is not defined"),
                                            )
                                        },
                                    }]),
                                    type_args: None,
                                })),
                            })),
                            alt: None,
                        }),
                        b::assign(r(0)?, value),
                    ]);
                }
                value
            }
            "GetByVal" | "FastArrayLoad" => b::member(r(1)?, r(2)?),
            "GetOwnPrivateBySym" => b::member(r(1)?, r(3)?),
            "PrivateIsIn" => b::binary(BinaryOp::In, r(1)?, r(2)?),
            "GetByIndex" => b::member(r(1)?, b::number(f64::from(uint(op, 2)?))),
            "GetByIdWithReceiverLong" => b::call(
                b::member(
                    b::member(b::id("_g"), b::string("Reflect")),
                    b::string("get"),
                ),
                vec![r(1)?, b::wtf8_string(self.string(uint(op, 4)?)?), r(3)?],
            ),
            "GetByValWithReceiver" => b::call(
                b::member(
                    b::member(b::id("_g"), b::string("Reflect")),
                    b::string("get"),
                ),
                vec![r(1)?, r(2)?, r(3)?],
            ),
            "GetPNameList" => {
                let list = b::member(b::id("_iteration_result"), b::number(0.0));
                return Ok(vec![
                    b::assign(
                        b::id("_iteration_result"),
                        b::call(b::id("_for_in_begin"), vec![r(1)?]),
                    ),
                    Stmt::If(IfStmt {
                        span: DUMMY_SP,
                        test: b::binary(BinaryOp::NotEqEq, list, b::undefined()),
                        cons: Box::new(Stmt::Block(b::block(vec![
                            b::assign(r(1)?, b::member(b::id("_iteration_result"), b::number(1.0))),
                            b::assign(r(0)?, b::member(b::id("_iteration_result"), b::number(0.0))),
                            b::assign(r(2)?, b::number(0.0)),
                            b::assign(
                                r(3)?,
                                b::member(
                                    b::member(b::id("_iteration_result"), b::number(0.0)),
                                    b::string("length"),
                                ),
                            ),
                        ]))),
                        alt: Some(Box::new(b::assign(r(0)?, b::undefined()))),
                    }),
                ]);
            }
            "GetNextPName" => {
                return Ok(vec![
                    b::assign(
                        b::id("_iteration_result"),
                        b::call(b::id("_for_in_next"), vec![r(1)?, r(2)?, r(3)?, r(4)?]),
                    ),
                    b::assign(r(0)?, b::member(b::id("_iteration_result"), b::number(0.0))),
                    Stmt::If(IfStmt {
                        span: DUMMY_SP,
                        test: b::binary(
                            BinaryOp::NotEqEq,
                            b::member(b::id("_iteration_result"), b::number(0.0)),
                            b::undefined(),
                        ),
                        cons: Box::new(b::assign(
                            r(3)?,
                            b::member(b::id("_iteration_result"), b::number(1.0)),
                        )),
                        alt: None,
                    }),
                ]);
            }
            "DelById" | "DelByIdLong" => b::unary(
                UnaryOp::Delete,
                b::member(r(1)?, b::wtf8_string(self.string(uint(op, 2)?)?)),
            ),
            "DelByVal" => b::unary(UnaryOp::Delete, b::member(r(1)?, r(2)?)),
            "PutByVal" | "PutByValLoose" | "PutByValStrict" | "FastArrayStore" => {
                return Ok(vec![b::assign(b::member(r(0)?, r(1)?), r(2)?)]);
            }
            "PutOwnPrivateBySym" => {
                return Ok(vec![b::assign(b::member(r(0)?, r(3)?), r(1)?)]);
            }
            "PutByValWithReceiver" => {
                return Ok(vec![b::expr(b::call(
                    b::member(
                        b::member(b::id("_g"), b::string("Reflect")),
                        b::string("set"),
                    ),
                    vec![r(0)?, r(1)?, r(2)?, r(3)?],
                ))]);
            }
            _ => unreachable!("property opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
