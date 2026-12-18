//! Call, construction, eval, and builtin opcode lowering.
//!
//! This family reconstructs Hermes calling conventions, wide argument frames,
//! constructor completion behavior, direct eval, and runtime builtin invocation.

use super::*;

impl Lower<'_> {
    pub(super) fn call_instruction(
        &self,
        f: &RawFunction,
        block: &[RawInstruction],
        op: &RawInstruction,
        resumable: bool,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "DirectEval"
                | "Call1"
                | "Call2"
                | "Call3"
                | "Call4"
                | "Call"
                | "CallLong"
                | "CallDirect"
                | "CallDirectLongIndex"
                | "CallWithNewTarget"
                | "CallWithNewTargetLong"
                | "Construct"
                | "ConstructLong"
                | "CallBuiltin"
                | "CallBuiltinLong"
                | "GetBuiltinClosure"
        ) {
            return None;
        }
        Some(self.lower_call_instruction(f, block, op, resumable))
    }

    fn lower_call_instruction(
        &self,
        f: &RawFunction,
        block: &[RawInstruction],
        op: &RawInstruction,
        resumable: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "DirectEval" => b::call(
                b::id("_direct_eval"),
                vec![r(1)?, b::boolean(uint(op, 2)? != 0)],
            ),
            "Call1" | "Call2" | "Call3" | "Call4" => {
                let args = (3..op.operands.len())
                    .map(r)
                    .collect::<Result<Vec<_>, _>>()?;
                if definitely_undefined_receiver(block, op)? {
                    b::call(r(1)?, args)
                } else {
                    b::call(b::id("_apply"), vec![r(1)?, r(2)?, b::array(args)])
                }
            }
            "Call" | "CallLong" => {
                let argument_count = uint(op, 2)?;
                if argument_count == 0 {
                    return Err(unsupported(f, op, "call has no this argument"));
                }
                // HBC 96 reserves six VM registers after the reverse-ordered
                // argument area at the end of the frame.
                let call_extra_registers = self.call_extra_registers();
                let first = f
                    .frame_size
                    .checked_sub(call_extra_registers + 1)
                    .ok_or_else(|| unsupported(f, op, "frame is too small for call arguments"))?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(f, op, "argument count exceeds the function frame")
                })?;
                let this_arg = register_number(f, first)?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                b::call(b::id("_apply"), vec![r(1)?, this_arg, b::array(args)])
            }
            "CallDirect" | "CallDirectLongIndex" => {
                let argument_count = uint(op, 1)?;
                if argument_count == 0 {
                    return Err(unsupported(f, op, "direct call has no this argument"));
                }
                let target = uint(op, 2)?;
                if target as usize >= self.raw.functions.len() {
                    return Err(unsupported(f, op, "invalid direct-call target"));
                }
                let call_extra_registers = self.call_extra_registers();
                let first = f
                    .frame_size
                    .checked_sub(call_extra_registers + 1)
                    .ok_or_else(|| {
                        unsupported(f, op, "frame is too small for direct-call arguments")
                    })?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(
                        f,
                        op,
                        "direct-call argument count exceeds the function frame",
                    )
                })?;
                let this_arg = register_number(f, first)?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                b::call(
                    b::id("_apply"),
                    vec![
                        b::call(
                            b::member(b::id("_make"), b::number(f64::from(target))),
                            vec![b::id("_env")],
                        ),
                        this_arg,
                        b::array(args),
                    ],
                )
            }
            "CallWithNewTarget" => {
                let argument_count = uint(op, 3)?;
                if argument_count == 0 {
                    return Err(unsupported(f, op, "super call has no this argument"));
                }
                let call_extra_registers = self.call_extra_registers();
                let first = f
                    .frame_size
                    .checked_sub(call_extra_registers + 1)
                    .ok_or_else(|| unsupported(f, op, "frame is too small for super arguments"))?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(f, op, "argument count exceeds the function frame")
                })?;
                let this_arg = register_number(f, first)?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                b::call(
                    b::id("_call_with_new_target"),
                    vec![r(1)?, r(2)?, this_arg, b::array(args)],
                )
            }
            "CallWithNewTargetLong" => {
                let (argument_count, first) = long_call_layout(f, op)?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(f, op, "argument count exceeds the function frame")
                })?;
                let this_arg = register_number(f, first)?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                b::call(
                    b::id("_call_with_new_target"),
                    vec![r(1)?, r(2)?, this_arg, b::array(args)],
                )
            }
            "Construct" | "ConstructLong" => {
                let argument_count = uint(op, 2)?;
                if argument_count == 0 {
                    return Err(unsupported(f, op, "construct has no this argument"));
                }
                let call_extra_registers = self.call_extra_registers();
                let first = f
                    .frame_size
                    .checked_sub(call_extra_registers + 1)
                    .ok_or_else(|| {
                        unsupported(f, op, "frame is too small for construct arguments")
                    })?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(f, op, "construct argument count exceeds the function frame")
                })?;
                let this_arg = register_number(f, first)?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                let external_construct =
                    b::function(None, vec![], vec![b::ret(b::new(r(1)?, args.clone()))]);
                b::call(
                    b::id("_construct_value"),
                    vec![r(1)?, this_arg, b::array(args), external_construct],
                )
            }
            "CallBuiltin" | "CallBuiltinLong" => {
                let builtin = uint(op, 1)?;
                let argument_count = uint(op, 2)?;
                if argument_count == 0 {
                    return Err(unsupported(f, op, "builtin call has no this argument"));
                }
                let call_extra_registers = self.call_extra_registers();
                let first = f
                    .frame_size
                    .checked_sub(call_extra_registers + 1)
                    .ok_or_else(|| {
                        unsupported(f, op, "frame is too small for builtin arguments")
                    })?;
                let last = first.checked_sub(argument_count - 1).ok_or_else(|| {
                    unsupported(f, op, "builtin argument count exceeds the function frame")
                })?;
                let args = (last..first)
                    .rev()
                    .map(|register| register_number(f, register))
                    .collect::<Result<Vec<_>, _>>()?;
                let ids = self.builtins;
                match builtin {
                    value if value == ids.silent_set_prototype_of && args.len() == 2 => {
                        b::call(b::id("_silent_set_prototype_of"), args)
                    }
                    value if value == ids.silent_set_prototype_of => {
                        return Err(unsupported(f, op, "invalid prototype-set arguments"));
                    }
                    // Arguments: the template's id, whether the cooked strings
                    // are the raw ones, the raw strings, then any cooked ones.
                    value if value == ids.get_template_object && args.len() >= 3 => b::call(
                        b::id("_template_object"),
                        vec![
                            args[0].clone(),
                            args[1].clone(),
                            b::array(args[2..].to_vec()),
                        ],
                    ),
                    value if value == ids.get_template_object => {
                        return Err(unsupported(f, op, "invalid template object arguments"));
                    }
                    value if value == ids.ensure_object => b::call(b::id("_ensure_object"), args),
                    value if value == ids.get_method => b::call(b::id("_get_method"), args),
                    value if value == ids.throw_type_error => {
                        b::call(b::id("_throw_type_error"), args)
                    }
                    value if Some(value) == ids.throw_reference_error => {
                        b::call(b::id("_throw_reference_error"), args)
                    }
                    value if resumable && Some(value) == ids.delegated_yield => {
                        return Ok(vec![
                            b::assign(b::id("_delegated"), b::boolean(true)),
                            b::assign(r(0)?, b::undefined()),
                        ]);
                    }
                    value if value == ids.copy_data_properties => {
                        b::call(b::id("_copy_data_properties"), args)
                    }
                    value if value == ids.copy_rest_args && args.len() == 1 => b::call(
                        b::id("_apply"),
                        vec![
                            b::id("_slice"),
                            b::id("arguments"),
                            b::array(vec![args[0].clone()]),
                        ],
                    ),
                    value if value == ids.copy_rest_args => {
                        return Err(unsupported(f, op, "invalid rest-argument copy"));
                    }
                    value if value == ids.array_spread && args.len() == 3 => {
                        b::call(b::id("_array_spread"), args)
                    }
                    value if value == ids.array_spread => {
                        return Err(unsupported(f, op, "invalid array-spread arguments"));
                    }
                    value if value == ids.apply && args.len() == 3 => b::call(
                        b::id("_apply"),
                        vec![args[0].clone(), args[2].clone(), args[1].clone()],
                    ),
                    value if value == ids.apply && args.len() == 2 => {
                        b::call(b::id("_construct_spread"), args)
                    }
                    value if value == ids.apply => {
                        return Err(unsupported(f, op, "invalid spread-call arguments"));
                    }
                    // `f.apply(thisArg, arguments)` once `f.apply` is known
                    // to be Function.prototype.apply.
                    value if Some(value) == ids.apply_arguments && args.len() == 2 => b::call(
                        b::id("_apply"),
                        vec![args[0].clone(), args[1].clone(), b::id("arguments")],
                    ),
                    // Both builtins go through Callable::construct when
                    // new.target is defined, which yields `this` unless the
                    // callee returns an object.
                    value if Some(value) == ids.apply_arguments && args.len() == 3 => b::call(
                        b::id("_construct_result"),
                        vec![
                            args[2].clone(),
                            args[1].clone(),
                            b::call(
                                b::id("_call_with_new_target"),
                                vec![
                                    args[0].clone(),
                                    args[2].clone(),
                                    args[1].clone(),
                                    b::id("arguments"),
                                ],
                            ),
                        ],
                    ),
                    value if Some(value) == ids.apply_with_new_target && args.len() == 4 => {
                        b::call(
                            b::id("_select_object"),
                            vec![
                                args[2].clone(),
                                b::call(
                                    b::id("_call_with_new_target"),
                                    vec![
                                        args[0].clone(),
                                        args[3].clone(),
                                        args[2].clone(),
                                        args[1].clone(),
                                    ],
                                ),
                            ],
                        )
                    }
                    value
                        if Some(value) == ids.apply_arguments
                            || Some(value) == ids.apply_with_new_target =>
                    {
                        return Err(unsupported(f, op, "invalid new-target call arguments"));
                    }
                    value if value == ids.exponentiation && args.len() == 2 => {
                        b::binary(BinaryOp::Exp, args[0].clone(), args[1].clone())
                    }
                    value if value == ids.exponentiation => {
                        return Err(unsupported(f, op, "invalid exponentiation arguments"));
                    }
                    // Hands a regex literal its group names. Decompiled
                    // CreateRegExp goes through the RegExp constructor, which
                    // finds them itself.
                    value if value == ids.init_regex_named_groups && args.len() == 2 => {
                        b::undefined()
                    }
                    _ => {
                        return Err(unsupported(
                            f,
                            op,
                            &format!("unsupported builtin call {builtin}"),
                        ));
                    }
                }
            }
            "GetBuiltinClosure" => {
                let builtin = uint(op, 1)?;
                let ids = self.builtins;
                if Some(builtin) == ids.global_this_symbol {
                    b::id("_symbol")
                } else if Some(builtin) == ids.spawn_async {
                    b::id("_spawn_async")
                } else if (Some(builtin) == ids.global_this_eval
                    || (ids.global_this_eval.is_none() && builtin == 1))
                    && has_function_opcode(f, "DirectEval")
                {
                    // HBC 96 has no globalThis.eval builtin; index 1 is the
                    // eval closure's historical slot there.
                    b::id("_eval")
                } else {
                    let async_driver = f
                        .instructions
                        .iter()
                        .any(|instruction| instruction.name == "ReifyArguments")
                        && f.instructions.iter().any(|instruction| {
                            matches!(
                                instruction.name.as_str(),
                                "CreateGeneratorClosure" | "CreateGeneratorClosureLongIndex"
                            )
                        });
                    if !async_driver {
                        return Err(unsupported(f, op, "unsupported builtin closure"));
                    }
                    b::id("_spawn_async")
                }
            }
            _ => unreachable!("call opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
