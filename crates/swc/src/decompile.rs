use crate::binary::{HbcContainer, decode_raw_module, parse_hbc_container_with_spec};
use crate::ir::{RawFunction, RawInstruction, RawModule, RawOperand};
use crate::spec_builtin as mercury_spec_builtin;
use crate::{Error, SwcModule, ast_builder as b, cfg, literal};
use num_bigint::BigInt;
use std::collections::{BTreeSet, HashSet};
use swc_core::{
    atoms::Wtf8Atom,
    common::{DUMMY_SP, FileName, SourceMap, SyntaxContext, sync::Lrc},
    ecma::{
        ast::*,
        parser::{Parser, StringInput, Syntax, lexer::Lexer},
        visit::{VisitMut, VisitMutWith},
    },
};

/// Hermes builtin method ids for one bytecode version, resolved by name
/// from that version's embedded spec. Builtins that not every supported
/// table defines are optional.
#[derive(Clone, Copy)]
struct BuiltinIds {
    global_this_symbol: Option<u32>,
    global_this_eval: Option<u32>,
    get_template_object: u32,
    silent_set_prototype_of: u32,
    ensure_object: u32,
    get_method: u32,
    throw_type_error: u32,
    throw_reference_error: Option<u32>,
    delegated_yield: Option<u32>,
    copy_data_properties: u32,
    copy_rest_args: u32,
    array_spread: u32,
    apply: u32,
    apply_arguments: Option<u32>,
    apply_with_new_target: Option<u32>,
    exponentiation: u32,
    init_regex_named_groups: u32,
    function_prototype_apply: Option<u32>,
    function_prototype_call: Option<u32>,
    spawn_async: Option<u32>,
}

fn builtin_ids(spec: &crate::spec::BytecodeSpec) -> Result<BuiltinIds, Error> {
    let index = |name: &str| {
        spec.builtin_index(name)
            .ok_or_else(|| Error::Bytecode(format!("missing builtin {name}")))
    };
    Ok(BuiltinIds {
        global_this_symbol: spec.builtin_index("globalThis.Symbol"),
        global_this_eval: spec.builtin_index("globalThis.eval"),
        get_template_object: index("getTemplateObject")?,
        silent_set_prototype_of: index("silentSetPrototypeOf")?,
        ensure_object: index("ensureObject")?,
        get_method: index("getMethod")?,
        throw_type_error: index("throwTypeError")?,
        throw_reference_error: spec.builtin_index("throwReferenceError"),
        delegated_yield: spec.builtin_index("generatorSetDelegated"),
        copy_data_properties: index("copyDataProperties")?,
        copy_rest_args: index("copyRestArgs")?,
        array_spread: index("arraySpread")?,
        apply: index("apply")?,
        apply_arguments: spec.builtin_index("applyArguments"),
        apply_with_new_target: spec.builtin_index("applyWithNewTarget"),
        exponentiation: index("exponentiationOperator")?,
        init_regex_named_groups: index("initRegexNamedGroups")?,
        function_prototype_apply: spec.builtin_index("functionPrototypeApply"),
        function_prototype_call: spec.builtin_index("functionPrototypeCall"),
        spawn_async: spec.builtin_index("spawnAsync"),
    })
}

/// Decompiles supported HBC 96 or HBC 98 bytecode into an executable [`SwcModule`].
///
/// The result is a behavioral reconstruction, not the original source. Register
/// temporaries and a basic-block dispatcher preserve evaluation order, while
/// generated runtime adapters reconstruct closures, exceptions, iterators,
/// generators, async functions, constructors, and other VM behavior. The returned
/// tree can be printed, edited with SWC visitors, or passed to
/// [`HbcCompiler`](crate::HbcCompiler).
///
/// Generated code assumes standard intrinsics such as `Reflect.apply`; arbitrary
/// host hooks and mutated globals are outside the compatibility contract.
///
/// # Errors
///
/// Returns [`Error::Version`] for input other than HBC 96 or HBC 98,
/// [`Error::Bytecode`] for malformed containers or instruction streams, and
/// [`Error::Unsupported`] for container features outside the decompiler's contract.
pub fn decompile(bytes: &[u8]) -> Result<SwcModule, Error> {
    let version = bytes
        .get(8..12)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
        .ok_or_else(|| Error::Bytecode("missing header".into()))?;
    if !matches!(version, 96 | 98) {
        return Err(Error::Version {
            expected: 96,
            actual: version,
        });
    }
    let spec = mercury_spec_builtin::load_spec(version)
        .ok_or_else(|| Error::Bytecode("missing spec".into()))?;
    let container = parse_hbc_container_with_spec(bytes, &spec.container)
        .map_err(|e| Error::Bytecode(e.to_string()))?;
    let h = &container.header;
    // The async bit records the presence of async functions; unlike static
    // builtins and statically resolved modules it does not change opcode meaning.
    if h.options.raw & !0b100 != 0 || h.cjs_module_count != 0 || h.segment_id != 0 {
        return Err(Error::Unsupported("bytecode options or modules".into()));
    }
    let raw = decode_raw_module(&container, bytes, &spec.bytecode)
        .map_err(|e| Error::Bytecode(e.to_string()))?;
    for function in &raw.functions {
        for table in &function.string_switch_tables {
            if table.global_index >= h.num_string_switch_imms {
                return Err(Error::Bytecode(format!(
                    "StringSwitchImm global index {} exceeds header count {}",
                    table.global_index, h.num_string_switch_imms
                )));
            }
        }
    }
    if h.global_code_index as usize >= raw.functions.len() {
        return Err(Error::Bytecode("invalid entry function".into()));
    }
    let closure_targets = |names: [&str; 2]| -> HashSet<usize> {
        raw.functions
            .iter()
            .flat_map(|function| &function.instructions)
            .filter(|op| names.contains(&op.name.as_str()))
            .filter_map(|op| uint(op, 2).ok())
            .map(|target| target as usize)
            .collect()
    };
    let generator_closures =
        closure_targets(["CreateGeneratorClosure", "CreateGeneratorClosureLongIndex"]);
    let generator_bodies = closure_targets(["CreateGenerator", "CreateGeneratorLongIndex"]);
    let async_closures = closure_targets(["CreateAsyncClosure", "CreateAsyncClosureLongIndex"]);
    let mut needs_define = raw
        .functions
        .iter()
        .flat_map(|function| &function.instructions)
        .any(|op| is_define_own(&op.name));
    let builtins = builtin_ids(&spec.bytecode)?;
    let needs_copy_data_runtime = has_builtin(&raw, builtins.copy_data_properties);
    let needs_array_spread_runtime = has_builtin(&raw, builtins.array_spread);
    let needs_template_runtime = has_builtin(&raw, builtins.get_template_object);
    needs_define |= needs_copy_data_runtime;
    needs_define |= needs_array_spread_runtime;
    needs_define |= needs_template_runtime;
    let needs_regexp = has_opcode(&raw, "CreateRegExp");
    let needs_bigint = raw.functions.iter().any(|function| {
        function.instructions.iter().any(|op| {
            matches!(
                op.name.as_str(),
                "LoadConstBigInt" | "LoadConstBigIntLongIndex"
            )
        })
    });
    let needs_direct_eval = has_opcode(&raw, "DirectEval");
    let needs_restricted_global = has_opcode(&raw, "ThrowIfHasRestrictedGlobalProperty");
    // Hermes emits functions it proved are never invoked (for example a
    // closure whose every call was inlined) with an empty body; calling one
    // is as invalid as reaching an Unreachable instruction.
    // Release hermesc also omits Unreachable itself, so a function may end
    // after a call proven never to return.
    let needs_unreachable = has_opcode(&raw, "Unreachable")
        || raw.functions.iter().any(|function| {
            function.instructions.last().is_none_or(|op| {
                !op.name.starts_with('J')
                    && !matches!(
                        op.name.as_str(),
                        "Ret"
                            | "Throw"
                            | "Unreachable"
                            | "SwitchImm"
                            | "UIntSwitchImm"
                            | "StringSwitchImm"
                    )
            })
        });
    let needs_empty = ["LoadConstEmpty", "ThrowIfEmpty", "ThrowIfThisInitialized"]
        .into_iter()
        .any(|name| has_opcode(&raw, name));
    let needs_coerce_this = has_opcode(&raw, "CoerceThisNS");
    let needs_class = [
        "CreateBaseClass",
        "CreateBaseClassLongIndex",
        "CreateDerivedClass",
        "CreateDerivedClassLongIndex",
    ]
    .into_iter()
    .any(|name| has_opcode(&raw, name));
    let needs_shape_runtime = version == 98
        && raw.functions.iter().any(|function| {
            function.instructions.iter().any(|op| {
                matches!(
                    op.name.as_str(),
                    "NewObjectWithBuffer"
                        | "NewObjectWithBufferLong"
                        | "NewObjectWithBufferAndParent"
                        | "PutOwnBySlotIdx"
                        | "PutOwnBySlotIdxLong"
                        | "GetOwnBySlotIdx"
                        | "GetOwnBySlotIdxLong"
                )
            })
        });
    needs_define |= needs_class;
    let resumable_functions = raw
        .functions
        .iter()
        .map(|function| {
            has_function_opcode(function, "StartGenerator")
                || generator_bodies.contains(&function.function_index)
        })
        .collect::<Vec<_>>();
    let argument_functions = raw
        .functions
        .iter()
        .map(|function| {
            function.instructions.iter().any(|op| {
                matches!(
                    op.name.as_str(),
                    "ReifyArguments"
                        | "ReifyArgumentsStrict"
                        | "ReifyArgumentsLoose"
                        | "GetArgumentsPropByVal"
                        | "GetArgumentsPropByValStrict"
                        | "GetArgumentsPropByValLoose"
                        | "GetArgumentsLength"
                ) || call_builtin_signature(op, builtins.copy_rest_args, Some(2))
            })
        })
        .collect::<Vec<_>>();
    let needs_arguments = argument_functions.iter().any(|value| *value);
    let needs_suspension = resumable_functions.iter().any(|value| *value);
    needs_define |= needs_suspension;
    // Hermes gives arrow functions no `prototype`, which a recovered `function`
    // would have. A construct-prohibited function becomes an arrow when its
    // body can't tell the difference: it never reads its own `this`,
    // `arguments` or `new.target`. Generators and async functions are also
    // construct-prohibited, but stay functions.
    let arrow_functions =
        raw.functions
            .iter()
            .map(|function| {
                let index = function.function_index;
                function.flags.prohibit_invoke == 1
                    && index != h.global_code_index as usize
                    && !generator_closures.contains(&index)
                    && !async_closures.contains(&index)
                    && !resumable_functions[index]
                    && !argument_functions[index]
                    && !function.instructions.iter().any(|op| {
                        reads_own_receiver(op) || reads_undeclared_parameter(function, op)
                    })
            })
            .collect::<Vec<_>>();
    let needs_numeric_runtime = ["Inc", "Dec", "ToNumeric"]
        .into_iter()
        .any(|name| has_opcode(&raw, name));
    let needs_typed_runtime = [
        "Add32", "Sub32", "Mul32", "Divi32", "Divu32", "Loadi8", "Loadu8", "Loadi16", "Loadu16",
        "Loadi32", "Loadu32", "Store8", "Store16", "Store32",
    ]
    .into_iter()
    .any(|name| has_opcode(&raw, name));
    let needs_property_enumeration = ["GetPNameList", "GetNextPName"]
        .into_iter()
        .any(|name| has_opcode(&raw, name));
    needs_define |= needs_property_enumeration;
    let needs_iterator_runtime = ["IteratorBegin", "IteratorNext", "IteratorClose"]
        .into_iter()
        .any(|name| has_opcode(&raw, name));
    let needs_prototype_runtime = has_builtin(&raw, builtins.silent_set_prototype_of)
        || needs_class
        || has_opcode(&raw, "LoadParentNoTraps");
    let needs_reference_error_runtime = builtins
        .throw_reference_error
        .is_some_and(|id| has_builtin(&raw, id));
    let needs_private_builtin_runtime = [
        builtins.ensure_object,
        builtins.get_method,
        builtins.throw_type_error,
    ]
    .into_iter()
    .chain(builtins.throw_reference_error)
    .any(|id| has_builtin(&raw, id));
    let needs_to_property_key = has_opcode(&raw, "ToPropertyKey");
    let needs_closure_env_runtime = has_opcode(&raw, "GetClosureEnvironment");
    let needs_construction = needs_class
        || raw.functions.iter().any(|function| {
            function.flags.prohibit_invoke != 2
                || function.instructions.iter().any(|op| {
                    matches!(
                        op.name.as_str(),
                        "Construct"
                            | "ConstructLong"
                            | "CreateThis"
                            | "CreateThisForNew"
                            | "CreateThisForSuper"
                            | "CallWithNewTarget"
                            | "CallWithNewTargetLong"
                            | "SelectObject"
                            | "GetNewTarget"
                    ) || call_builtin_signature(op, builtins.apply, Some(3))
                        || builtins
                            .apply_arguments
                            .is_some_and(|id| call_builtin_signature(op, id, Some(4)))
                        || builtins
                            .apply_with_new_target
                            .is_some_and(|id| call_builtin_signature(op, id, None))
                })
        });
    let lower = Lower {
        version,
        container: &container,
        raw: &raw,
        builtins,
        arrow_functions: &arrow_functions,
        generator_closures: &generator_closures,
        closure_envs: needs_closure_env_runtime,
    };
    let mut globals = Vec::new();
    let mut seen_globals = HashSet::new();
    let names = container
        .function_headers
        .iter()
        .map(|header| lower.string(header.function_name))
        .collect::<Result<Vec<_>, _>>()?;
    let needs_function_name_runtime = names
        .iter()
        .zip(&arrow_functions)
        .any(|(name, arrow)| named_at_runtime(name, *arrow));
    needs_define |= needs_function_name_runtime;
    let mut prefix = "_mercury".to_owned();
    while names
        .iter()
        .filter_map(|name| name.as_str())
        .any(|name| name.starts_with(&prefix))
    {
        prefix.push('_');
    }
    let mut wrapper_body = Vec::new();
    let mut function_templates = Vec::new();
    let mut factory_bodies = Vec::new();
    if needs_unreachable {
        wrapper_body.push(b::var(
            "_unreachable",
            Some(b::new(
                b::id("_error"),
                vec![b::string("Unreachable instruction encountered")],
            )),
        ));
    }
    if needs_empty {
        wrapper_body.push(b::var("_empty", Some(b::empty_object())));
    }
    if needs_numeric_runtime {
        wrapper_body.extend(numeric_runtime());
    }
    if needs_typed_runtime {
        wrapper_body.extend(typed_runtime());
    }
    if needs_restricted_global {
        wrapper_body.extend(restricted_global_runtime());
    }
    if needs_coerce_this {
        wrapper_body.extend(coerce_this_runtime());
    }
    if needs_direct_eval {
        wrapper_body.extend(direct_eval_runtime());
    }
    if needs_property_enumeration {
        wrapper_body.extend(property_enumeration_runtime());
    }
    if needs_iterator_runtime {
        wrapper_body.extend(iterator_runtime());
    }
    if needs_private_builtin_runtime && !needs_suspension {
        wrapper_body.extend(private_builtin_runtime());
    }
    if needs_copy_data_runtime {
        wrapper_body.extend(copy_data_properties_runtime());
    }
    if needs_prototype_runtime {
        wrapper_body.extend(prototype_runtime());
    }
    if needs_to_property_key {
        wrapper_body.extend(property_key_runtime());
    }
    if needs_closure_env_runtime {
        wrapper_body.extend(closure_env_runtime());
    }
    if needs_array_spread_runtime {
        wrapper_body.extend(array_spread_runtime());
    }
    if needs_template_runtime {
        wrapper_body.extend(template_object_runtime());
    }
    if needs_function_name_runtime {
        wrapper_body.extend(function_name_runtime());
    }
    if needs_construction {
        wrapper_body.extend(construction_runtime());
    }
    if needs_class {
        wrapper_body.extend(class_runtime());
    }
    if needs_shape_runtime {
        wrapper_body.extend(shape_runtime());
    }
    if needs_suspension {
        wrapper_body.extend(suspension_runtime());
    }
    for f in &raw.functions {
        if f.frame_size > 65_536 {
            return Err(Error::Unsupported(
                "decompiler register budget exceeded".into(),
            ));
        }
        if f.flags.prohibit_invoke > 2 {
            return Err(Error::Unsupported(format!(
                "function {}: invocation flags",
                f.function_index
            )));
        }
        for op in &f.instructions {
            if op.name == "DeclareGlobalVar" {
                let name = lower.string(uint(op, 0)?)?;
                let Some(name) = name.as_str() else {
                    return Err(unsupported(
                        f,
                        op,
                        "global name is not a supported identifier",
                    ));
                };
                if !global_var_name(name) {
                    return Err(unsupported(
                        f,
                        op,
                        "global name is not a supported identifier",
                    ));
                }
                if f.function_index != h.global_code_index as usize {
                    return Err(unsupported(
                        f,
                        op,
                        "global declaration outside the entry function",
                    ));
                }
                if seen_globals.insert(name.to_owned()) {
                    globals.push(name.to_owned());
                }
            }
        }
        let name = lower.string(container.function_headers[f.function_index].function_name)?;
        // Hermes uses non-JavaScript labels such as `#method#` for class
        // method bodies. The class-definition helpers install their observable
        // names, so these labels must not become function-expression bindings.
        let generated_name = internal_function_name(&name) || needs_runtime_function_name(&name);
        let params = (1..f.param_count).map(|i| format!("_a{i}")).collect();
        let body = lower.function(
            f,
            resumable_functions[f.function_index],
            needs_construction,
            argument_functions[f.function_index],
            needs_unreachable,
        )?;
        let arrow = arrow_functions[f.function_index];
        let mut function = if arrow {
            b::arrow(params, body)
        } else {
            b::function(
                if name.is_empty() || generated_name {
                    None
                } else {
                    name.as_str()
                },
                params,
                body,
            )
        };
        if named_at_runtime(&name, arrow) {
            function = b::call(
                b::id("_name_function"),
                vec![function, b::wtf8_string(name.clone())],
            );
        }
        if needs_construction {
            function = b::call(b::id("_mark_function"), vec![function]);
        }
        // A generator object's prototype comes from the generator function
        // that was called, which its body reaches as `_callee`.
        let factory = if generator_closures.contains(&f.function_index) {
            vec![
                b::var(
                    "_callee",
                    Some(b::call(
                        b::id("_generator_function"),
                        vec![function.clone()],
                    )),
                ),
                b::ret(b::id("_callee")),
            ]
        } else {
            vec![b::ret(function.clone())]
        };
        function_templates.push(function);
        factory_bodies.push(factory);
    }

    // Most closures can be emitted directly at their creation site, capturing
    // the current environment without a separate factory invocation. Keep a
    // factory table for generators, resumable bodies, and recursive cycles.
    let dependencies = raw
        .functions
        .iter()
        .map(|function| {
            function
                .instructions
                .iter()
                .filter(|op| {
                    matches!(
                        op.name.as_str(),
                        "CreateClosure"
                            | "CreateClosureLongIndex"
                            | "CreateBaseClass"
                            | "CreateBaseClassLongIndex"
                            | "CreateDerivedClass"
                            | "CreateDerivedClassLongIndex"
                            | "CreateGenerator"
                            | "CreateGeneratorLongIndex"
                            | "CreateGeneratorClosure"
                            | "CreateGeneratorClosureLongIndex"
                            | "CreateAsyncClosure"
                            | "CreateAsyncClosureLongIndex"
                    )
                })
                .map(|op| {
                    let operand = if op.name.starts_with("CreateDerivedClass") {
                        4
                    } else if op.name.starts_with("CreateBaseClass") {
                        3
                    } else {
                        2
                    };
                    uint(op, operand).map(|target| target as usize)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut inlineable = raw
        .functions
        .iter()
        .map(|function| {
            !generator_closures.contains(&function.function_index)
                && !async_closures.contains(&function.function_index)
                && !resumable_functions[function.function_index]
                && dependencies[function.function_index].is_empty()
                && function.instructions.iter().all(|op| {
                    !matches!(
                        op.name.as_str(),
                        "GetEnvironment" | "GetParentEnvironment" | "CreateFunctionEnvironment"
                    )
                })
        })
        .collect::<Vec<_>>();
    mark_closure_cycles(&dependencies, &mut inlineable);
    let needed_factories = dependencies
        .iter()
        .flatten()
        .filter(|target| !inlineable[**target])
        .copied()
        .collect::<BTreeSet<_>>();
    if !needed_factories.is_empty() {
        wrapper_body.push(b::var("_make", Some(b::array(vec![]))));
    }
    let mut expander = FunctionExpander::new(&function_templates, &inlineable);
    for index in needed_factories.iter().copied() {
        let mut factory = factory_bodies[index].clone();
        expander.expand_statements(&mut factory);
        wrapper_body.push(b::assign(
            b::member(b::id("_make"), b::number(index as f64)),
            b::function(None, vec!["_env".into()], factory),
        ));
    }
    let mut global = expander.expand(h.global_code_index as usize, b::undefined());

    // Global var declarations stay at script scope, retaining global binding
    // behaviour. Everything introduced by the decompiler lives inside the IIFE.
    let mut body: Vec<_> = globals.iter().map(|name| b::var(name, None)).collect();
    wrapper_body.push(b::ret(b::call(
        b::id("_apply"),
        vec![global.clone(), b::id("_g"), b::array(vec![])],
    )));
    let mut wrapper_params = vec!["_g".into(), "_apply".into()];
    let mut wrapper_args = vec![
        b::this(),
        b::member(
            b::member(b::this(), b::string("Reflect")),
            b::string("apply"),
        ),
    ];
    if needs_define {
        wrapper_params.push("_define".into());
        wrapper_args.push(b::member(
            b::member(b::this(), b::string("Reflect")),
            b::string("defineProperty"),
        ));
    }
    if needs_regexp {
        wrapper_params.push("_regexp".into());
        wrapper_args.push(b::member(b::this(), b::string("RegExp")));
    }
    if needs_bigint {
        wrapper_params.push("_bigint".into());
        wrapper_args.push(b::member(b::this(), b::string("BigInt")));
    }
    if needs_direct_eval {
        wrapper_params.push("_eval".into());
        wrapper_args.push(b::member(b::this(), b::string("eval")));
    }
    if needs_typed_runtime {
        wrapper_params.push("_data_view".into());
        wrapper_args.push(b::member(b::this(), b::string("DataView")));
        wrapper_params.push("_imul".into());
        wrapper_args.push(b::member(
            b::member(b::this(), b::string("Math")),
            b::string("imul"),
        ));
    }
    if needs_restricted_global {
        wrapper_params.push("_syntax_error".into());
        wrapper_args.push(b::member(b::this(), b::string("SyntaxError")));
    }
    if needs_unreachable {
        wrapper_params.push("_error".into());
        wrapper_args.push(b::member(b::this(), b::string("Error")));
    }
    if needs_suspension {
        for (name, global) in [
            ("_promise", "Promise"),
            ("_symbol", "Symbol"),
            ("_weak_map", "WeakMap"),
        ] {
            wrapper_params.push(name.into());
            wrapper_args.push(b::member(b::this(), b::string(global)));
        }
    }
    if needs_arguments {
        wrapper_params.push("_slice".into());
        wrapper_args.push(b::member(
            b::member(
                b::member(b::this(), b::string("Array")),
                b::string("prototype"),
            ),
            b::string("slice"),
        ));
    }
    if needs_property_enumeration
        || needs_copy_data_runtime
        || needs_coerce_this
        || needs_restricted_global
        || needs_prototype_runtime
        || needs_suspension
    {
        wrapper_params.push("_object".into());
        wrapper_args.push(b::member(b::this(), b::string("Object")));
    }
    if needs_iterator_runtime && !needs_suspension {
        wrapper_params.push("_symbol".into());
        wrapper_args.push(b::member(b::this(), b::string("Symbol")));
    }
    if needs_copy_data_runtime || needs_to_property_key {
        wrapper_params.push("_own_keys".into());
        wrapper_args.push(b::member(
            b::member(b::this(), b::string("Reflect")),
            b::string("ownKeys"),
        ));
    }
    if needs_closure_env_runtime {
        wrapper_params.push("_closure_envs".into());
        wrapper_args.push(b::new(b::member(b::this(), b::string("WeakMap")), vec![]));
    }
    if needs_copy_data_runtime {
        wrapper_params.push("_has_own".into());
        wrapper_args.push(b::member(
            b::member(
                b::member(b::this(), b::string("Object")),
                b::string("prototype"),
            ),
            b::string("hasOwnProperty"),
        ));
    }
    if needs_copy_data_runtime || needs_restricted_global {
        wrapper_params.push("_get_own_descriptor".into());
        wrapper_args.push(b::member(
            b::member(b::this(), b::string("Object")),
            b::string("getOwnPropertyDescriptor"),
        ));
    }
    if needs_template_runtime {
        wrapper_params.push("_freeze".into());
        wrapper_args.push(b::member(
            b::member(b::this(), b::string("Object")),
            b::string("freeze"),
        ));
        wrapper_params.push("_template_objects".into());
        wrapper_args.push(b::call(
            b::member(
                b::member(b::this(), b::string("Object")),
                b::string("create"),
            ),
            vec![b::null()],
        ));
    }
    if needs_prototype_runtime {
        for (name, intrinsic) in [
            ("_set_prototype_of", "setPrototypeOf"),
            ("_get_prototype_of", "getPrototypeOf"),
        ] {
            wrapper_params.push(name.into());
            wrapper_args.push(b::member(
                b::member(b::this(), b::string("Object")),
                b::string(intrinsic),
            ));
        }
    }
    if needs_shape_runtime {
        wrapper_params.push("_shape_map".into());
        wrapper_args.push(b::member(b::this(), b::string("WeakMap")));
    }
    if needs_construction {
        for (name, value) in [
            (
                "_object_create",
                b::member(
                    b::member(b::this(), b::string("Object")),
                    b::string("create"),
                ),
            ),
            (
                "_object_prototype",
                b::member(
                    b::member(b::this(), b::string("Object")),
                    b::string("prototype"),
                ),
            ),
            ("_weak_set", b::member(b::this(), b::string("WeakSet"))),
            (
                "_reflect_construct",
                b::member(
                    b::member(b::this(), b::string("Reflect")),
                    b::string("construct"),
                ),
            ),
        ] {
            wrapper_params.push(name.into());
            wrapper_args.push(value);
        }
    }
    if needs_suspension
        || needs_construction
        || needs_iterator_runtime
        || needs_copy_data_runtime
        || needs_closure_env_runtime
        || needs_array_spread_runtime
        || needs_private_builtin_runtime
    {
        wrapper_params.push("_type_error".into());
        wrapper_args.push(b::member(b::this(), b::string("TypeError")));
    }
    if needs_reference_error_runtime {
        wrapper_params.push("_reference_error".into());
        wrapper_args.push(b::member(b::this(), b::string("ReferenceError")));
    }
    if wrapper_params.len() == 2
        && wrapper_body.len() == 1
        && !raw.functions[h.global_code_index as usize]
            .flags
            .strict_mode
        && !uses_identifier(&mut global, "_apply")
    {
        global.visit_mut_with(&mut Namespace(prefix.clone()));
        global.visit_mut_with(&mut ReplaceIdentifier {
            from: format!("{prefix}_g"),
            to: "globalThis".into(),
        });
        body.push(b::expr(b::call(b::paren(global), vec![])));
        return Ok(SwcModule::generated(Program::Script(Script {
            span: DUMMY_SP,
            body,
            shebang: None,
        })));
    }
    let mut wrapper = b::function(None, wrapper_params, wrapper_body);
    wrapper.visit_mut_with(&mut Namespace(prefix));
    body.push(b::expr(b::call(b::paren(wrapper), wrapper_args)));
    Ok(SwcModule::generated(Program::Script(Script {
        span: DUMMY_SP,
        body,
        shebang: None,
    })))
}

fn uses_identifier(expression: &mut Expr, name: &str) -> bool {
    struct Finder<'a> {
        name: &'a str,
        found: bool,
    }
    impl VisitMut for Finder<'_> {
        fn visit_mut_ident(&mut self, identifier: &mut Ident) {
            self.found |= identifier.sym == *self.name;
        }
    }
    let mut finder = Finder { name, found: false };
    expression.visit_mut_with(&mut finder);
    finder.found
}

struct ReplaceIdentifier {
    from: String,
    to: String,
}

impl VisitMut for ReplaceIdentifier {
    fn visit_mut_ident(&mut self, identifier: &mut Ident) {
        if identifier.sym == *self.from {
            identifier.sym = self.to.clone().into();
        }
    }
}

fn mark_closure_cycles(dependencies: &[Vec<usize>], inlineable: &mut [bool]) {
    fn visit(
        index: usize,
        dependencies: &[Vec<usize>],
        inlineable: &mut [bool],
        states: &mut [u8],
        stack: &mut Vec<usize>,
    ) {
        if states[index] != 0 || !inlineable[index] {
            return;
        }
        states[index] = 1;
        stack.push(index);
        for &target in &dependencies[index] {
            if !inlineable[target] {
                continue;
            }
            if states[target] == 0 {
                visit(target, dependencies, inlineable, states, stack);
            } else if states[target] == 1 {
                let cycle_start = stack
                    .iter()
                    .position(|entry| *entry == target)
                    .expect("visiting closure is on the dependency stack");
                for &cyclic in &stack[cycle_start..] {
                    inlineable[cyclic] = false;
                }
            }
        }
        stack.pop();
        states[index] = 2;
    }

    let mut states = vec![0; dependencies.len()];
    let mut stack = Vec::new();
    for index in 0..dependencies.len() {
        visit(index, dependencies, inlineable, &mut states, &mut stack);
    }
}

struct FunctionExpander<'a> {
    templates: &'a [Box<Expr>],
    inlineable: &'a [bool],
}

impl<'a> FunctionExpander<'a> {
    fn new(templates: &'a [Box<Expr>], inlineable: &'a [bool]) -> Self {
        Self {
            templates,
            inlineable,
        }
    }

    fn expand(&mut self, index: usize, environment: Box<Expr>) -> Box<Expr> {
        let mut expanded = self.templates[index].clone();
        expanded.visit_mut_with(&mut EnvironmentSubstitutor {
            environment: &environment,
            function_depth: 0,
        });
        self.expand_expr(&mut expanded);
        expanded
    }

    fn expand_expr(&mut self, expression: &mut Expr) {
        expression.visit_mut_with(&mut ClosureInlineVisitor { expander: self });
    }

    fn expand_statements(&mut self, statements: &mut [Stmt]) {
        for statement in statements {
            statement.visit_mut_with(&mut ClosureInlineVisitor { expander: self });
        }
    }
}

struct EnvironmentSubstitutor<'a> {
    environment: &'a Expr,
    function_depth: usize,
}

impl VisitMut for EnvironmentSubstitutor<'_> {
    fn visit_mut_expr(&mut self, expression: &mut Expr) {
        if self.function_depth == 1
            && matches!(expression, Expr::Ident(identifier) if identifier.sym == *"_env")
        {
            *expression = self.environment.clone();
            return;
        }
        expression.visit_mut_children_with(self);
    }

    fn visit_mut_fn_expr(&mut self, expression: &mut FnExpr) {
        if self.function_depth != 0 {
            return;
        }
        self.function_depth += 1;
        expression.function.visit_mut_with(self);
        self.function_depth -= 1;
    }

    fn visit_mut_arrow_expr(&mut self, expression: &mut ArrowExpr) {
        if self.function_depth != 0 {
            return;
        }
        self.function_depth += 1;
        expression.visit_mut_children_with(self);
        self.function_depth -= 1;
    }
}

struct ClosureInlineVisitor<'a, 'b> {
    expander: &'a mut FunctionExpander<'b>,
}

impl VisitMut for ClosureInlineVisitor<'_, '_> {
    fn visit_mut_expr(&mut self, expression: &mut Expr) {
        if let Some((target, environment)) = closure_factory_target(expression)
            && self.expander.inlineable[target]
        {
            *expression = *self.expander.expand(target, environment);
            return;
        }
        expression.visit_mut_children_with(self);
    }
}

fn closure_factory_target(expression: &Expr) -> Option<(usize, Box<Expr>)> {
    let Expr::Call(call) = expression else {
        return None;
    };
    if call.args.len() != 1 || call.args[0].spread.is_some() {
        return None;
    }
    let Callee::Expr(callee) = &call.callee else {
        return None;
    };
    let Expr::Member(member) = callee.as_ref() else {
        return None;
    };
    let Expr::Ident(object) = member.obj.as_ref() else {
        return None;
    };
    if object.sym != *"_make" {
        return None;
    }
    let MemberProp::Computed(property) = &member.prop else {
        return None;
    };
    let Expr::Lit(Lit::Num(index)) = property.expr.as_ref() else {
        return None;
    };
    let index = index.value;
    (index >= 0.0 && index.fract() == 0.0 && index <= usize::MAX as f64)
        .then(|| (index as usize, call.args[0].expr.clone()))
}

// Keep generated local names distinct from named function-expression bindings.
// Otherwise a source function named `_g` could capture our global-object helper.
struct Namespace(String);
impl VisitMut for Namespace {
    fn visit_mut_ident(&mut self, ident: &mut Ident) {
        if ident.sym != *"arguments" {
            ident.sym = format!("{}{}", self.0, ident.sym).into();
        }
    }
    fn visit_mut_fn_expr(&mut self, expr: &mut FnExpr) {
        // The original function name is observable; only rename its internals.
        expr.function.visit_mut_with(self);
    }
}

fn environment_slot_count(
    slots: u32,
    f: &RawFunction,
    op: &RawInstruction,
) -> Result<usize, Error> {
    if slots > 65_536 {
        return Err(unsupported(f, op, "environment slot budget exceeded"));
    }
    usize::try_from(slots)
        .map_err(|_| unsupported(f, op, "environment size does not fit this platform"))
}

struct Lower<'a> {
    version: u32,
    container: &'a HbcContainer,
    raw: &'a RawModule,
    builtins: BuiltinIds,
    arrow_functions: &'a [bool],
    generator_closures: &'a HashSet<usize>,
    /// Whether closures record their creation environment for
    /// `GetClosureEnvironment`.
    closure_envs: bool,
}
impl Lower<'_> {
    fn with_closure_env(&self, closure: Box<Expr>, environment: Box<Expr>) -> Box<Expr> {
        if self.closure_envs {
            b::call(b::id("_with_env"), vec![closure, environment])
        } else {
            closure
        }
    }
    fn call_extra_registers(&self) -> u32 {
        if self.version == 98 { 7 } else { 6 }
    }

    fn string(&self, id: u32) -> Result<Wtf8Atom, Error> {
        let error = || Error::Bytecode(format!("invalid string {id}"));
        let entry = self
            .container
            .small_string_table_entries
            .get(id as usize)
            .ok_or_else(error)?;
        let (offset, len) = if entry.is_overflowed {
            let entry = self
                .container
                .overflow_string_table_entries
                .get(entry.offset as usize)
                .ok_or_else(error)?;
            (entry.offset as usize, entry.length as usize)
        } else {
            (entry.offset as usize, entry.length as usize)
        };
        let end = offset
            .checked_add(
                len.checked_mul(if entry.is_utf16 { 2 } else { 1 })
                    .ok_or_else(error)?,
            )
            .ok_or_else(error)?;
        let data = self
            .container
            .string_storage
            .get(offset..end)
            .ok_or_else(error)?;
        if entry.is_utf16 {
            let (units, _) = data.as_chunks::<2>();
            Ok(wtf8_from_utf16(
                units.iter().map(|bytes| u16::from_le_bytes(*bytes)),
            ))
        } else {
            Ok(wtf8_from_utf16(data.iter().map(|byte| u16::from(*byte))))
        }
    }
    fn function(
        &self,
        f: &RawFunction,
        resumable: bool,
        construction_runtime: bool,
        uses_arguments: bool,
        fatal_unreachable: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let mut body = Vec::new();
        if f.flags.strict_mode {
            body.push(b::expr(b::string("use strict")));
        }
        if f.instructions.is_empty() {
            body.push(Stmt::Throw(ThrowStmt {
                span: DUMMY_SP,
                arg: b::id("_unreachable"),
            }));
            return Ok(body);
        }
        if construction_runtime {
            // An arrow has no `new.target` of its own.
            let entered = b::call(b::id("_enter_function"), vec![]);
            body.push(b::var(
                "_function_new_target",
                Some(if self.arrow_functions[f.function_index] {
                    entered
                } else {
                    b::binary(BinaryOp::LogicalOr, b::new_target(), entered)
                }),
            ));
            let prohibited = match f.flags.prohibit_invoke {
                0 => Some(b::binary(
                    BinaryOp::EqEqEq,
                    b::id("_function_new_target"),
                    b::undefined(),
                )),
                1 => Some(b::binary(
                    BinaryOp::NotEqEq,
                    b::id("_function_new_target"),
                    b::undefined(),
                )),
                _ => None,
            };
            if let Some(test) = prohibited {
                body.push(Stmt::If(IfStmt {
                    span: DUMMY_SP,
                    test,
                    cons: Box::new(Stmt::Throw(ThrowStmt {
                        span: DUMMY_SP,
                        arg: b::new(
                            b::id("_type_error"),
                            vec![b::string("invalid function invocation")],
                        ),
                    })),
                    alt: None,
                }));
            }
        }
        if resumable {
            body.push(b::var("_this", Some(b::this())));
            body.push(b::var("_args", Some(b::id("arguments"))));
        }
        if uses_arguments {
            body.push(b::var(
                "_param_args",
                Some(b::call(
                    b::id("_apply"),
                    vec![b::id("_slice"), b::id("arguments"), b::array(vec![])],
                )),
            ));
        }
        for r in 0..f.frame_size {
            body.push(b::var(&format!("_r{r}"), None));
        }
        if f.instructions.iter().any(|op| {
            matches!(
                op.name.as_str(),
                "CreateBaseClass"
                    | "CreateBaseClassLongIndex"
                    | "CreateDerivedClass"
                    | "CreateDerivedClassLongIndex"
            )
        }) {
            body.push(b::var("_class", None));
        }
        if f.instructions.iter().any(|op| is_define_own(&op.name)) {
            body.push(b::var("_desc", None));
        }
        if f.instructions.iter().any(|op| {
            matches!(
                op.name.as_str(),
                "GetPNameList" | "GetNextPName" | "IteratorBegin" | "IteratorNext"
            )
        }) {
            body.push(b::var("_iteration_result", None));
        }
        if !f.exception_handlers.is_empty() {
            body.push(b::var("_thrown", None));
        }
        body.push(b::var("_pc", Some(b::number(0.0))));
        if resumable {
            body.push(b::var("_suspended", Some(b::boolean(false))));
            body.push(b::var("_delegated", Some(b::boolean(false))));
        }
        let deferred_constructor_prototypes = f
            .instructions
            .windows(2)
            .filter_map(|pair| {
                let get = &pair[0];
                let create = &pair[1];
                if !matches!(
                    get.name.as_str(),
                    "GetById" | "GetByIdShort" | "GetByIdLong"
                ) || create.name != "CreateThis"
                {
                    return None;
                }
                Some((get, create))
            })
            .map(|(get, create)| {
                let is_constructor_prototype = uint(get, 0)? == uint(create, 1)?
                    && uint(get, 1)? == uint(create, 2)?
                    && self.string(uint(get, 3)?)? == "prototype";
                Ok(is_constructor_prototype.then_some(get.offset))
            })
            .collect::<Result<Vec<_>, Error>>()?
            .into_iter()
            .flatten()
            .collect::<HashSet<_>>();
        let mut cases = Vec::new();
        for block in cfg::blocks(f)? {
            let mut stmts = Vec::new();
            let mut terminated = false;
            for op in block.instructions {
                if op.name == "StringSwitchImm" {
                    let table = f
                        .string_switch_tables
                        .iter()
                        .find(|table| table.instruction_offset == op.offset)
                        .ok_or_else(|| unsupported(f, op, "missing string switch table"))?;
                    // The runtime builds `table[str] = target` on string
                    // content, so a duplicated label keeps only its last
                    // entry even when distinct ids share the text.
                    let labels = table
                        .cases
                        .iter()
                        .map(|case| self.string(case.string_id))
                        .collect::<Result<Vec<_>, Error>>()?;
                    let mut survivors = std::collections::HashMap::new();
                    for (label, case) in labels.iter().zip(table.cases.iter()) {
                        survivors.insert(label, case);
                    }
                    let mut switch_cases = labels
                        .iter()
                        .zip(table.cases.iter())
                        .filter(|(label, case)| survivors[label] == *case)
                        .map(|(label, case)| {
                            Ok(SwitchCase {
                                span: DUMMY_SP,
                                test: Some(b::wtf8_string(label.clone())),
                                cons: vec![
                                    set_pc(cfg::switch_target(op.offset, case.displacement)?),
                                    Stmt::Break(BreakStmt {
                                        span: DUMMY_SP,
                                        label: None,
                                    }),
                                ],
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?;
                    switch_cases.push(SwitchCase {
                        span: DUMMY_SP,
                        test: None,
                        cons: vec![set_pc(cfg::relative_target(op, 3)?)],
                    });
                    stmts.push(Stmt::Switch(SwitchStmt {
                        span: DUMMY_SP,
                        body_ctxt: SyntaxContext::empty(),
                        discriminant: register(f, op, 0)?,
                        cases: switch_cases,
                    }));
                    stmts.push(Stmt::Continue(ContinueStmt {
                        span: DUMMY_SP,
                        label: None,
                    }));
                    terminated = true;
                } else if matches!(op.name.as_str(), "SwitchImm" | "UIntSwitchImm") {
                    let table = f
                        .switch_tables
                        .iter()
                        .find(|table| table.instruction_offset == op.offset)
                        .ok_or_else(|| unsupported(f, op, "missing switch table"))?;
                    let mut switch_cases = table
                        .displacements
                        .iter()
                        .enumerate()
                        .map(|(index, displacement)| {
                            let value = table
                                .min_case
                                .checked_add(index as u32)
                                .ok_or_else(|| unsupported(f, op, "switch case value overflows"))?;
                            Ok(SwitchCase {
                                span: DUMMY_SP,
                                test: Some(b::number(f64::from(value))),
                                cons: vec![
                                    set_pc(cfg::switch_target(op.offset, *displacement)?),
                                    Stmt::Break(BreakStmt {
                                        span: DUMMY_SP,
                                        label: None,
                                    }),
                                ],
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?;
                    switch_cases.push(SwitchCase {
                        span: DUMMY_SP,
                        test: None,
                        cons: vec![set_pc(cfg::relative_target(op, 2)?)],
                    });
                    stmts.push(Stmt::Switch(SwitchStmt {
                        span: DUMMY_SP,
                        body_ctxt: SyntaxContext::empty(),
                        discriminant: register(f, op, 0)?,
                        cases: switch_cases,
                    }));
                    stmts.push(Stmt::Continue(ContinueStmt {
                        span: DUMMY_SP,
                        label: None,
                    }));
                    terminated = true;
                } else if op.name.starts_with('J') {
                    let target = cfg::target(op)?;
                    let name = op.name.strip_suffix("Long").unwrap_or(&op.name);
                    if name == "Jmp" {
                        stmts.push(set_pc(target));
                    } else {
                        let next = block
                            .next
                            .ok_or_else(|| unsupported(f, op, "conditional has no fallthrough"))?;
                        stmts.push(Stmt::If(IfStmt {
                            span: DUMMY_SP,
                            test: branch_condition(f, op, &self.builtins)?,
                            cons: Box::new(set_pc(target)),
                            alt: Some(Box::new(set_pc(next))),
                        }));
                    }
                    stmts.push(Stmt::Continue(ContinueStmt {
                        span: DUMMY_SP,
                        label: None,
                    }));
                    terminated = true;
                } else {
                    stmts.extend(self.instruction(
                        f,
                        block.instructions,
                        op,
                        resumable,
                        uses_arguments,
                        deferred_constructor_prototypes.contains(&op.offset),
                    )?);
                    terminated = matches!(op.name.as_str(), "Ret" | "Throw" | "Unreachable")
                        || call_builtin_signature(op, self.builtins.throw_type_error, None)
                        || self
                            .builtins
                            .throw_reference_error
                            .is_some_and(|id| call_builtin_signature(op, id, None));
                }
            }
            if !terminated {
                if let Some(next) = block.next {
                    stmts.push(set_pc(next));
                    stmts.push(Stmt::Continue(ContinueStmt {
                        span: DUMMY_SP,
                        label: None,
                    }));
                } else {
                    // Without assertions hermesc omits Unreachable, so a
                    // function can end after a call proven never to return.
                    stmts.push(Stmt::Throw(ThrowStmt {
                        span: DUMMY_SP,
                        arg: b::id("_unreachable"),
                    }));
                }
            }
            cases.push(SwitchCase {
                span: DUMMY_SP,
                test: Some(b::number(f64::from(block.start))),
                cons: stmts,
            });
        }
        let dispatch = Stmt::Switch(SwitchStmt {
            span: DUMMY_SP,
            body_ctxt: SyntaxContext::empty(),
            discriminant: b::id("_pc"),
            cases,
        });
        let loop_body = if f.exception_handlers.is_empty() {
            vec![dispatch]
        } else {
            let mut catch_body = Vec::new();
            if fatal_unreachable {
                catch_body.push(Stmt::If(IfStmt {
                    span: DUMMY_SP,
                    test: b::binary(BinaryOp::EqEqEq, b::id("_caught"), b::id("_unreachable")),
                    cons: Box::new(Stmt::Throw(ThrowStmt {
                        span: DUMMY_SP,
                        arg: b::id("_caught"),
                    })),
                    alt: None,
                }));
            }
            for handler in &f.exception_handlers {
                catch_body.push(Stmt::If(IfStmt {
                    span: DUMMY_SP,
                    test: b::binary(
                        BinaryOp::LogicalAnd,
                        b::binary(
                            BinaryOp::LtEq,
                            b::number(f64::from(handler.start)),
                            b::id("_pc"),
                        ),
                        b::binary(
                            BinaryOp::Lt,
                            b::id("_pc"),
                            b::number(f64::from(handler.end)),
                        ),
                    ),
                    cons: Box::new(Stmt::Block(b::block(vec![
                        b::assign(b::id("_thrown"), b::id("_caught")),
                        set_pc(handler.target),
                        Stmt::Continue(ContinueStmt {
                            span: DUMMY_SP,
                            label: None,
                        }),
                    ]))),
                    alt: None,
                }));
            }
            catch_body.push(Stmt::Throw(ThrowStmt {
                span: DUMMY_SP,
                arg: b::id("_caught"),
            }));
            vec![Stmt::Try(Box::new(TryStmt {
                span: DUMMY_SP,
                block: b::block(vec![dispatch]),
                handler: Some(CatchClause {
                    span: DUMMY_SP,
                    param: Some(Pat::Ident(b::ident("_caught").into())),
                    body: b::block(catch_body),
                }),
                finalizer: None,
            }))]
        };
        let dispatch_loop = Stmt::While(WhileStmt {
            span: DUMMY_SP,
            test: b::boolean(true),
            body: Box::new(Stmt::Block(b::block(loop_body))),
        });
        if resumable {
            let step_body = if self.version == 98 {
                vec![set_pc(0), dispatch_loop]
            } else {
                vec![dispatch_loop]
            };
            body.push(b::ret(b::function(
                None,
                vec!["_action".into(), "_resume".into()],
                step_body,
            )));
        } else {
            body.push(dispatch_loop);
        }
        Ok(body)
    }
    fn instruction(
        &self,
        f: &RawFunction,
        block: &[RawInstruction],
        op: &RawInstruction,
        resumable: bool,
        uses_arguments: bool,
        deferred_constructor_prototype: bool,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
            "DeclareGlobalVar" => return Ok(vec![]),
            "ThrowIfHasRestrictedGlobalProperty" => {
                return Ok(vec![b::expr(b::call(
                    b::id("_throw_if_restricted_global"),
                    vec![b::wtf8_string(self.string(uint(op, 0)?)?)],
                ))]);
            }
            // Environment arrays store their parent at index 0 and bytecode
            // slots at index + 1. Passing the exact same array to each child
            // preserves shared mutation between sibling closures.
            "CreateEnvironment" if self.version == 96 => {
                let slots = environment_slot_count(f.environment_size, f, op)?;
                let mut values = Vec::with_capacity(slots.saturating_add(1));
                values.push(b::id("_env"));
                values.extend((0..slots).map(|_| b::undefined()));
                b::array(values)
            }
            "CreateEnvironment" | "CreateInnerEnvironment" => {
                let slots = environment_slot_count(uint(op, 2)?, f, op)?;
                let mut values = Vec::with_capacity(slots.saturating_add(1));
                values.push(r(1)?);
                values.extend((0..slots).map(|_| b::undefined()));
                b::array(values)
            }
            "CreateFunctionEnvironment" | "CreateTopLevelEnvironment" => {
                let slots = environment_slot_count(uint(op, 1)?, f, op)?;
                let mut values = Vec::with_capacity(slots.saturating_add(1));
                values.push(if op.name == "CreateTopLevelEnvironment" {
                    b::null()
                } else {
                    b::id("_env")
                });
                values.extend((0..slots).map(|_| b::undefined()));
                b::array(values)
            }
            "CreateBaseClass"
            | "CreateBaseClassLongIndex"
            | "CreateDerivedClass"
            | "CreateDerivedClassLongIndex" => {
                let derived = op.name.starts_with("CreateDerivedClass");
                let target = uint(op, if derived { 4 } else { 3 })?;
                if target as usize >= self.raw.functions.len() {
                    return Err(Error::Bytecode("invalid class target".into()));
                }
                let constructor = b::call(
                    b::member(b::id("_make"), b::number(f64::from(target))),
                    vec![r(2)?],
                );
                let class = self.with_closure_env(
                    b::call(
                        b::id("_create_class"),
                        vec![
                            constructor,
                            if derived { r(3)? } else { b::undefined() },
                            b::boolean(derived),
                        ],
                    ),
                    r(2)?,
                );
                return Ok(vec![
                    b::assign(b::id("_class"), class),
                    b::assign(r(1)?, b::member(b::id("_class"), b::string("prototype"))),
                    b::assign(r(0)?, b::id("_class")),
                ]);
            }
            "CreateClosure"
            | "CreateClosureLongIndex"
            | "CreateGeneratorClosure"
            | "CreateGeneratorClosureLongIndex"
            | "CreateAsyncClosure"
            | "CreateAsyncClosureLongIndex" => {
                let target = uint(op, 2)?;
                if target as usize >= self.raw.functions.len() {
                    return Err(Error::Bytecode("invalid closure target".into()));
                }
                self.with_closure_env(
                    b::call(
                        b::member(b::id("_make"), b::number(f64::from(target))),
                        vec![r(1)?],
                    ),
                    r(1)?,
                )
            }
            "GetEnvironment" | "GetParentEnvironment" => {
                let (mut environment, levels) = match op.name.as_str() {
                    "GetParentEnvironment" => (b::id("_env"), uint(op, 1)?),
                    _ if self.version == 98 => (r(1)?, uint(op, 2)?),
                    _ => (b::id("_env"), uint(op, 1)?),
                };
                for _ in 0..levels {
                    environment = b::member(environment, b::number(0.0));
                }
                environment
            }
            "LoadFromEnvironment" | "LoadFromEnvironmentL" => {
                b::member(r(1)?, environment_slot(op, 2)?)
            }
            "StoreToEnvironment"
            | "StoreToEnvironmentL"
            | "StoreNPToEnvironment"
            | "StoreNPToEnvironmentL" => {
                return Ok(vec![b::assign(
                    b::member(r(0)?, environment_slot(op, 1)?),
                    r(2)?,
                )]);
            }
            "GetGlobalObject" => b::id("_g"),
            "TypeOfIs" => type_of_is_condition(f, op)?,
            "ToPropertyKey" => b::call(b::id("_to_property_key"), vec![r(1)?]),
            "GetClosureEnvironment" => b::call(b::id("_closure_env"), vec![r(1)?]),
            "GetNewTarget" => b::id("_function_new_target"),
            "LoadParentNoTraps" | "TypedLoadParent" => {
                b::call(b::id("_get_prototype_of"), vec![r(1)?])
            }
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
            "ThrowIfEmpty" => {
                return Ok(vec![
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
                ]);
            }
            "ThrowIfThisInitialized" => {
                return Ok(vec![Stmt::If(IfStmt {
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
                })]);
            }
            "Ret" if resumable && self.version == 96 => {
                return Ok(vec![Stmt::If(IfStmt {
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
                })]);
            }
            "Ret" => return Ok(vec![b::ret(r(0)?)]),
            "Throw" => {
                return Ok(vec![Stmt::Throw(ThrowStmt {
                    span: DUMMY_SP,
                    arg: r(0)?,
                })]);
            }
            "Unreachable" => {
                return Ok(vec![Stmt::Throw(ThrowStmt {
                    span: DUMMY_SP,
                    arg: b::id("_unreachable"),
                })]);
            }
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
            "NewArray" | "NewFastArray" => b::sparse_array(
                usize::try_from(uint(op, 1)?)
                    .map_err(|_| unsupported(f, op, "array length does not fit this platform"))?,
            ),
            "FastArrayLength" => b::member(r(1)?, b::string("length")),
            "NewArrayWithBuffer" | "NewArrayWithBufferLong" => {
                let length = uint(op, 1)?;
                let literal_count = uint(op, 2)?;
                if literal_count > length {
                    return Err(unsupported(f, op, "literal count exceeds the array length"));
                }
                let values = self.literal_values(f, op, uint(op, 3)?, literal_count)?;
                b::array_with_trailing_holes(
                    values,
                    usize::try_from(length).map_err(|_| {
                        unsupported(f, op, "array length does not fit this platform")
                    })?,
                )
            }
            "NewObjectWithBuffer" | "NewObjectWithBufferLong" => {
                if self.version == 98 {
                    let entries = self.shaped_object_entries(f, op, uint(op, 1)?, uint(op, 2)?)?;
                    let keys = self.shaped_object_keys(f, op, uint(op, 1)?)?;
                    b::call(
                        b::id("_shaped_object"),
                        vec![
                            b::object(entries),
                            b::array(keys.into_iter().map(Box::new).collect()),
                        ],
                    )
                } else {
                    b::object(self.object_entries(
                        f,
                        op,
                        uint(op, 2)?,
                        uint(op, 3)?,
                        uint(op, 4)?,
                    )?)
                }
            }
            "NewObjectWithBufferAndParent" => {
                let entries = self.shaped_object_entries(f, op, uint(op, 2)?, uint(op, 3)?)?;
                let keys = self.shaped_object_keys(f, op, uint(op, 2)?)?;
                b::call(
                    b::id("_shaped_object"),
                    vec![
                        b::object_with_parent_and_entries(r(1)?, entries),
                        b::array(keys.into_iter().map(Box::new).collect()),
                    ],
                )
            }
            "NewObjectWithParent" => b::object_with_parent(r(1)?),
            "GetOwnBySlotIdx" | "GetOwnBySlotIdxLong" => b::member(
                r(1)?,
                b::call(
                    b::id("_own_slot_key"),
                    vec![r(1)?, b::number(f64::from(uint(op, 2)?))],
                ),
            ),
            "PutOwnBySlotIdx" | "PutOwnBySlotIdxLong" => {
                return Ok(vec![b::assign(
                    b::member(
                        r(0)?,
                        b::call(
                            b::id("_own_slot_key"),
                            vec![r(0)?, b::number(f64::from(uint(op, 2)?))],
                        ),
                    ),
                    r(1)?,
                )]);
            }
            "PutOwnByIndex"
            | "PutOwnByIndexL"
            | "DefineOwnByIndex"
            | "DefineOwnByIndexL"
            | "DefineOwnInDenseArray"
            | "DefineOwnInDenseArrayL" => {
                return Ok(define_own(
                    r(0)?,
                    b::number(f64::from(uint(op, 2)?)),
                    r(1)?,
                    true,
                ));
            }
            "PutNewOwnByIdShort"
            | "PutNewOwnById"
            | "PutNewOwnByIdLong"
            | "PutNewOwnNEById"
            | "PutNewOwnNEByIdLong" => {
                return Ok(define_own(
                    r(0)?,
                    b::wtf8_string(self.string(uint(op, 2)?)?),
                    r(1)?,
                    !op.name.starts_with("PutNewOwnNE"),
                ));
            }
            "DefineOwnById" | "DefineOwnByIdLong" => {
                return Ok(define_own(
                    r(0)?,
                    b::wtf8_string(self.string(uint(op, 3)?)?),
                    r(1)?,
                    true,
                ));
            }
            "PutOwnByVal" | "DefineOwnByVal" => {
                let enumerable = match uint(op, 3)? {
                    0 => false,
                    1 => true,
                    _ => return Err(unsupported(f, op, "invalid enumerable flag")),
                };
                return Ok(define_own(r(0)?, r(2)?, r(1)?, enumerable));
            }
            "AddOwnPrivateBySym" => {
                return Ok(define_own(r(0)?, r(2)?, r(1)?, false));
            }
            "PutOwnGetterSetterByVal" | "DefineOwnGetterSetterByVal" => {
                let enumerable = match uint(op, 4)? {
                    0 => false,
                    1 => true,
                    _ => return Err(unsupported(f, op, "invalid enumerable flag")),
                };
                return Ok(define_accessor(r(0)?, r(1)?, r(2)?, r(3)?, enumerable));
            }
            "CreatePrivateName" => b::call(
                b::member(b::id("_g"), b::string("Symbol")),
                vec![b::wtf8_string(self.string(uint(op, 1)?)?)],
            ),
            "NewObject" => b::empty_object(),
            "CacheNewObject" => {
                let _ = (r(0)?, r(1)?, uint(op, 2)?, uint(op, 3)?);
                return Ok(vec![]);
            }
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
            "Debugger" => {
                return Ok(vec![Stmt::Debugger(DebuggerStmt { span: DUMMY_SP })]);
            }
            "AsyncBreakCheck" => return Ok(vec![]),
            "ProfilePoint" => {
                uint(op, 0)?;
                return Ok(vec![]);
            }
            _ => return Err(unsupported(f, op, "opcode has no verified SWC lowering")),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }

    fn literal_values(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        offset: u32,
        count: u32,
    ) -> Result<Vec<Expr>, Error> {
        self.buffer_values(f, op, &self.container.literal_value_buffer, offset, count)
    }

    fn big_int(&self, id: u32) -> Result<String, Error> {
        let entry = self
            .container
            .big_int_entries
            .get(id as usize)
            .ok_or_else(|| Error::Bytecode(format!("invalid bigint {id}")))?;
        let start = entry.first as usize;
        let end = start
            .checked_add(entry.second as usize)
            .ok_or_else(|| Error::Bytecode("bigint storage range overflows".into()))?;
        let bytes = self
            .container
            .big_int_storage
            .get(start..end)
            .ok_or_else(|| Error::Bytecode(format!("invalid bigint {id}")))?;
        Ok(BigInt::from_signed_bytes_le(bytes).to_string())
    }

    fn buffer_values(
        &self,
        _f: &RawFunction,
        _op: &RawInstruction,
        buffer: &[u8],
        offset: u32,
        count: u32,
    ) -> Result<Vec<Expr>, Error> {
        literal::decode_buffer_for_version(buffer, offset, count, self.version)?
            .into_iter()
            .map(|value| match value {
                literal::LiteralValue::Null => Ok(*b::null()),
                literal::LiteralValue::Undefined => Ok(*b::undefined()),
                literal::LiteralValue::Bool(value) => Ok(*b::boolean(value)),
                literal::LiteralValue::Number(value) => Ok(*double(value)),
                literal::LiteralValue::String(id) => Ok(*b::wtf8_string(self.string(id)?)),
            })
            .collect()
    }

    fn shaped_object_keys(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        shape_index: u32,
    ) -> Result<Vec<Expr>, Error> {
        let shape = self
            .container
            .object_shape_table
            .get(shape_index as usize)
            .ok_or_else(|| unsupported(f, op, "invalid object shape index"))?;
        literal::decode_buffer_for_version(
            &self.container.object_key_buffer,
            shape.key_buffer_offset,
            shape.num_props,
            self.version,
        )?
        .into_iter()
        .map(|key| match key {
            literal::LiteralValue::String(id) => Ok(*b::wtf8_string(self.string(id)?)),
            literal::LiteralValue::Number(number)
                if number.is_finite()
                    && number >= 0.0
                    && number <= f64::from(u32::MAX)
                    && number.fract() == 0.0 =>
            {
                Ok(*b::number(number))
            }
            _ => Err(unsupported(f, op, "invalid buffered object key")),
        })
        .collect()
    }

    fn shaped_object_entries(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        shape_index: u32,
        value_offset: u32,
    ) -> Result<Vec<(Expr, Expr)>, Error> {
        let shape = self
            .container
            .object_shape_table
            .get(shape_index as usize)
            .ok_or_else(|| unsupported(f, op, "invalid object shape index"))?;
        let keys = literal::decode_buffer_for_version(
            &self.container.object_key_buffer,
            shape.key_buffer_offset,
            shape.num_props,
            self.version,
        )?;
        let values = self.literal_values(f, op, value_offset, shape.num_props)?;
        keys.into_iter()
            .zip(values)
            .map(|(key, value)| {
                let key = match key {
                    literal::LiteralValue::String(id) => *b::wtf8_string(self.string(id)?),
                    literal::LiteralValue::Number(number)
                        if number.is_finite()
                            && number >= 0.0
                            && number <= f64::from(u32::MAX)
                            && number.fract() == 0.0 =>
                    {
                        *b::number(number)
                    }
                    _ => return Err(unsupported(f, op, "invalid buffered object key")),
                };
                Ok((key, value))
            })
            .collect()
    }

    fn object_entries(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        count: u32,
        key_offset: u32,
        value_offset: u32,
    ) -> Result<Vec<(Expr, Expr)>, Error> {
        let keys = literal::decode_buffer_for_version(
            &self.container.object_key_buffer,
            key_offset,
            count,
            self.version,
        )?;
        let values = self.buffer_values(
            f,
            op,
            &self.container.object_value_buffer,
            value_offset,
            count,
        )?;
        keys.into_iter()
            .zip(values)
            .map(|(key, value)| {
                let key = match key {
                    literal::LiteralValue::String(id) => *b::wtf8_string(self.string(id)?),
                    literal::LiteralValue::Number(number)
                        if number.is_finite()
                            && number >= 0.0
                            && number <= f64::from(u32::MAX)
                            && number.fract() == 0.0 =>
                    {
                        *b::number(number)
                    }
                    _ => return Err(unsupported(f, op, "invalid buffered object key")),
                };
                Ok((key, value))
            })
            .collect()
    }
}

fn long_call_layout(f: &RawFunction, call: &RawInstruction) -> Result<(u32, u32), Error> {
    let Some(call_index) = f
        .instructions
        .iter()
        .position(|instruction| instruction.offset == call.offset)
    else {
        return Err(unsupported(f, call, "missing long call"));
    };
    let mut count_register = uint(call, 3)?;
    let mut first_argument = None;
    for instruction in f.instructions[..call_index].iter().rev() {
        if !defines_first_register(&instruction.name)
            || uint(instruction, 0).ok() != Some(count_register)
        {
            continue;
        }
        if matches!(instruction.name.as_str(), "Mov" | "MovLong") {
            count_register = uint(instruction, 1)?;
            first_argument.get_or_insert(count_register);
            continue;
        }
        let argument_count = match instruction.name.as_str() {
            "LoadConstZero" => 0,
            "LoadConstUInt8" => uint(instruction, 1)?,
            "LoadConstInt" => match instruction.operands.get(1) {
                Some(RawOperand::I32(value)) if *value >= 0 => *value as u32,
                _ => return Err(unsupported(f, call, "invalid long-call argument count")),
            },
            "LoadConstDouble" => match instruction.operands.get(1) {
                Some(RawOperand::F64(value))
                    if *value >= 0.0 && *value <= f64::from(u32::MAX) && value.fract() == 0.0 =>
                {
                    *value as u32
                }
                _ => return Err(unsupported(f, call, "invalid long-call argument count")),
            },
            _ => {
                return Err(unsupported(
                    f,
                    call,
                    "long-call argument count is not constant",
                ));
            }
        };
        if argument_count == 0 {
            return Err(unsupported(f, call, "long call has no this argument"));
        }
        let frame_first = f
            .frame_size
            .checked_sub(8)
            .ok_or_else(|| unsupported(f, call, "frame is too small for long-call arguments"))?;
        let uses_frame_end = f.instructions[..call_index].iter().any(|instruction| {
            defines_first_register(&instruction.name)
                && uint(instruction, 0).ok() == Some(frame_first)
        });
        let first = if uses_frame_end {
            frame_first
        } else {
            first_argument.unwrap_or(count_register)
        };
        return Ok((argument_count, first));
    }
    Err(unsupported(f, call, "missing long-call argument count"))
}

fn definitely_undefined_receiver(
    block: &[RawInstruction],
    call: &RawInstruction,
) -> Result<bool, Error> {
    let receiver = uint(call, 2)?;
    let Some(call_index) = block
        .iter()
        .position(|instruction| instruction.offset == call.offset)
    else {
        return Ok(false);
    };
    for instruction in block[..call_index].iter().rev() {
        if !defines_first_register(&instruction.name) {
            return Ok(false);
        }
        if uint(instruction, 0).ok() == Some(receiver) {
            return Ok(instruction.name == "LoadConstUndefined");
        }
    }
    Ok(false)
}

fn defines_first_register(name: &str) -> bool {
    name.starts_with("Load")
        || name.starts_with("Create")
        || name.starts_with("Get")
        || name.starts_with("TryGet")
        || name.starts_with("New")
        || name.starts_with("Call")
        || name.starts_with("Construct")
        || matches!(
            name,
            "Mov"
                | "MovLong"
                | "Catch"
                | "CoerceThisNS"
                | "DirectEval"
                | "ReifyArguments"
                | "SelectObject"
                | "IteratorBegin"
                | "IteratorNext"
                | "Eq"
                | "Neq"
                | "StrictEq"
                | "StrictNeq"
                | "Less"
                | "LessEq"
                | "Greater"
                | "GreaterEq"
                | "LShift"
                | "RShift"
                | "URshift"
                | "Add"
                | "Add32"
                | "Sub"
                | "Sub32"
                | "Mul"
                | "Mul32"
                | "Div"
                | "Divi32"
                | "Divu32"
                | "Mod"
                | "BitOr"
                | "BitXor"
                | "BitAnd"
                | "IsIn"
                | "InstanceOf"
                | "Not"
                | "Negate"
                | "ToNumber"
                | "ToNumeric"
                | "ToInt32"
                | "TypeOf"
                | "BitNot"
                | "Inc"
                | "Dec"
        )
}

fn uint(op: &RawInstruction, index: usize) -> Result<u32, Error> {
    match op.operands.get(index) {
        Some(RawOperand::U8(v)) => Ok(u32::from(*v)),
        Some(RawOperand::U16(v)) => Ok(u32::from(*v)),
        Some(RawOperand::U32(v)) => Ok(*v),
        _ => Err(Error::Bytecode(format!(
            "invalid operand {index} for {}",
            op.name
        ))),
    }
}
fn register(f: &RawFunction, op: &RawInstruction, index: usize) -> Result<Box<Expr>, Error> {
    let r = uint(op, index)?;
    register_number(f, r)
}
fn register_number(f: &RawFunction, register: u32) -> Result<Box<Expr>, Error> {
    let r = register;
    if r >= f.frame_size {
        return Err(Error::Bytecode(format!(
            "register {r} outside function {} frame",
            f.function_index
        )));
    }
    Ok(b::id(&format!("_r{r}")))
}
fn environment_slot(op: &RawInstruction, index: usize) -> Result<Box<Expr>, Error> {
    let slot = uint(op, index)?;
    let index = slot
        .checked_add(1)
        .ok_or_else(|| Error::Bytecode("environment slot overflows address space".into()))?;
    Ok(b::number(f64::from(index)))
}
fn unsupported(f: &RawFunction, op: &RawInstruction, reason: &str) -> Error {
    Error::Unsupported(format!(
        "function {} offset 0x{:x}: {}: {reason}",
        f.function_index, op.offset, op.name
    ))
}
fn is_define_own(name: &str) -> bool {
    matches!(
        name,
        "PutOwnByIndex"
            | "PutOwnByIndexL"
            | "DefineOwnByIndex"
            | "DefineOwnByIndexL"
            | "DefineOwnInDenseArray"
            | "DefineOwnInDenseArrayL"
            | "PutNewOwnByIdShort"
            | "PutNewOwnById"
            | "PutNewOwnByIdLong"
            | "PutNewOwnNEById"
            | "PutNewOwnNEByIdLong"
            | "PutOwnByVal"
            | "PutOwnGetterSetterByVal"
            | "DefineOwnById"
            | "DefineOwnByIdLong"
            | "DefineOwnByVal"
            | "DefineOwnGetterSetterByVal"
            | "AddOwnPrivateBySym"
    )
}
fn accessor_name(name: &str) -> bool {
    name.starts_with("get ") || name.starts_with("set ")
}
fn internal_function_name(name: &Wtf8Atom) -> bool {
    name.as_str().is_some_and(|name| {
        name.starts_with("?anon_") || (name.starts_with('#') && name.ends_with('#'))
    })
}
fn needs_runtime_function_name(name: &Wtf8Atom) -> bool {
    if name.is_empty() || internal_function_name(name) {
        return false;
    }
    name.as_str()
        .is_none_or(|name| accessor_name(name) || !valid_name(name))
}
fn has_opcode(raw: &RawModule, name: &str) -> bool {
    raw.functions
        .iter()
        .flat_map(|function| &function.instructions)
        .any(|op| op.name == name)
}
fn has_builtin(raw: &RawModule, builtin: u32) -> bool {
    raw.functions
        .iter()
        .flat_map(|function| &function.instructions)
        .filter(|op| matches!(op.name.as_str(), "CallBuiltin" | "CallBuiltinLong"))
        .any(|op| match op.operands.get(1) {
            Some(RawOperand::U8(value)) => u32::from(*value) == builtin,
            Some(RawOperand::U32(value)) => *value == builtin,
            _ => false,
        })
}
fn call_builtin_signature(op: &RawInstruction, builtin: u32, argument_count: Option<u32>) -> bool {
    if !matches!(op.name.as_str(), "CallBuiltin" | "CallBuiltinLong") {
        return false;
    }
    let operand_value = |operand: Option<&RawOperand>| match operand {
        Some(RawOperand::U8(value)) => Some(u32::from(*value)),
        Some(RawOperand::U32(value)) => Some(*value),
        _ => None,
    };
    operand_value(op.operands.get(1)) == Some(builtin)
        && argument_count.is_none_or(|count| operand_value(op.operands.get(2)) == Some(count))
}
/// Whether lowering `op` reads the function's own `this`, `arguments` or
/// `new.target`, so the function can't be recovered as an arrow.
fn reads_own_receiver(op: &RawInstruction) -> bool {
    match op.name.as_str() {
        "LoadThisNS"
        | "CoerceThisNS"
        | "GetNewTarget"
        | "CreateGenerator"
        | "CreateGeneratorLongIndex"
        | "GetBuiltinClosure"
        | "DirectEval"
        | "ReifyArguments"
        | "GetArgumentsPropByVal"
        | "GetArgumentsLength"
        | "StartGenerator" => true,
        "LoadParam" | "LoadParamLong" => uint(op, 1).is_ok_and(|index| index == 0),
        _ => false,
    }
}
/// Whether `op` reads a parameter past the function's declared count. Hermes
/// leaves defaulted parameters out of the count, which is the function's
/// `length`, and an arrow could only reach them through a rest parameter,
/// which would change that `length`.
fn reads_undeclared_parameter(function: &RawFunction, op: &RawInstruction) -> bool {
    matches!(op.name.as_str(), "LoadParam" | "LoadParamLong")
        && uint(op, 1).is_ok_and(|index| index >= function.param_count)
}
/// Whether a recovered function gets its name at run time: names that aren't
/// identifiers, and arrows, which can't carry a name in source.
fn named_at_runtime(name: &Wtf8Atom, arrow: bool) -> bool {
    needs_runtime_function_name(name)
        || (arrow && !name.is_empty() && !internal_function_name(name))
}
fn has_function_opcode(function: &RawFunction, name: &str) -> bool {
    function.instructions.iter().any(|op| op.name == name)
}
fn numeric_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _increment(_value) {
    return ++_value;
}
function _decrement(_value) {
    return --_value;
}
function _to_numeric(_value) {
    return _value++;
}
"#;
    embedded_runtime("mercury-numeric-runtime.js", SOURCE)
}

fn typed_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _add32(left, right) { return (left + right) | 0; }
function _sub32(left, right) { return (left - right) | 0; }
function _mul32(left, right) { return _imul(left, right); }
function _divi32(left, right) { return ((left | 0) / (right | 0)) | 0; }
function _divu32(left, right) {
    return (((left | 0) >>> 0) / ((right | 0) >>> 0)) | 0;
}
function _memory_view(memory) {
    return new _data_view(memory.buffer, memory.byteOffset, memory.byteLength);
}
function _memory_address(address, width) {
    address = (address | 0) >>> 0;
    return address - address % width;
}
function _load_i8(memory, address) {
    return _memory_view(memory).getInt8(_memory_address(address, 1));
}
function _load_u8(memory, address) {
    return _memory_view(memory).getUint8(_memory_address(address, 1));
}
function _load_i16(memory, address) {
    return _memory_view(memory).getInt16(_memory_address(address, 2), true);
}
function _load_u16(memory, address) {
    return _memory_view(memory).getUint16(_memory_address(address, 2), true);
}
function _load_i32(memory, address) {
    return _memory_view(memory).getInt32(_memory_address(address, 4), true);
}
function _load_u32(memory, address) {
    return _memory_view(memory).getUint32(_memory_address(address, 4), true) | 0;
}
function _store8(memory, address, value) {
    _memory_view(memory).setInt8(_memory_address(address, 1), value);
}
function _store16(memory, address, value) {
    _memory_view(memory).setInt16(_memory_address(address, 2), value, true);
}
function _store32(memory, address, value) {
    _memory_view(memory).setInt32(_memory_address(address, 4), value, true);
}
"#;
    embedded_runtime("mercury-typed-runtime.js", SOURCE)
}

fn restricted_global_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _throw_if_restricted_global(_name) {
    var _descriptor = _apply(_get_own_descriptor, _object, [_g, _name]);
    if (_descriptor !== void 0 && !_descriptor["configurable"]) {
        throw new _syntax_error("Name is a restricted global identifier");
    }
}
"#;
    embedded_runtime("mercury-restricted-global-runtime.js", SOURCE)
}
fn coerce_this_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _coerce_this(_value) {
    if (_value === null || _value === void 0) {
        return _g;
    }
    return _object(_value);
}
"#;
    embedded_runtime("mercury-coerce-this-runtime.js", SOURCE)
}
fn direct_eval_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _direct_eval(_source, _strict_caller) {
    if (_strict_caller && typeof _source === "string") {
        _source = "\"use strict\";\n" + _source;
    }
    return _eval(_source);
}
"#;
    embedded_runtime("mercury-direct-eval-runtime.js", SOURCE)
}
fn property_enumeration_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _for_in_begin(_value) {
    if (_value === null || _value === void 0) {
        return [void 0, _value];
    }
    var _boxed = _object(_value);
    var _names = [];
    for (var _name in _boxed) {
        // Defined, not assigned, so setters on Object.prototype don't see it.
        _define(_names, _names["length"], {
            value: _name,
            writable: true,
            enumerable: true,
            configurable: true
        });
    }
    return [_names, _boxed];
}
function _for_in_next(_names, _object_value, _index, _size) {
    while (_index < _size) {
        var _name = _names[_index++];
        if (_name in _object_value) {
            return [_name, _index];
        }
    }
    return [void 0, _index];
}
"#;
    embedded_runtime("mercury-property-enumeration-runtime.js", SOURCE)
}
fn iterator_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _is_object(_value) {
    return _value !== null && (typeof _value === "object" || typeof _value === "function");
}
function _iterator_begin(_source) {
    var _method = _source[_symbol["iterator"]];
    var _iterator_value = _apply(_method, _source, []);
    if (!_is_object(_iterator_value)) {
        throw new _type_error("iterator method did not return an object");
    }
    return [_iterator_value, _iterator_value["next"]];
}
function _iterator_next(_iterator_value, _next) {
    var _result = _apply(_next, _iterator_value, []);
    if (!_is_object(_result)) {
        throw new _type_error("iterator.next() did not return an object");
    }
    if (_result["done"]) {
        return [void 0, void 0];
    }
    return [_result["value"], _iterator_value];
}
function _iterator_close(_iterator_value, _ignore_inner_exception) {
    if (!_is_object(_iterator_value)) {
        return;
    }
    try {
        var _close = _iterator_value["return"];
        if (_close === null || _close === void 0) {
            return;
        }
        var _result = _apply(_close, _iterator_value, []);
        if (!_is_object(_result)) {
            throw new _type_error("iterator.return() did not return an object");
        }
    } catch (_error) {
        if (!_ignore_inner_exception) {
            throw _error;
        }
    }
}
"#;
    embedded_runtime("mercury-iterator-runtime.js", SOURCE)
}
fn copy_data_properties_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _copy_data_properties(_target, _source, _excluded) {
    if (_target === null || (typeof _target !== "object" && typeof _target !== "function")) {
        return void 0;
    }
    if (_source === null || _source === void 0) {
        return _target;
    }
    var _from = _object(_source);
    var _keys = _apply(_own_keys, void 0, [_from]);
    for (var _index = 0; _index < _keys["length"]; _index++) {
        var _key = _keys[_index];
        // Excluded keys are skipped before their descriptors are read.
        if (_excluded !== void 0 && _apply(_has_own, _excluded, [_key])) {
            continue;
        }
        var _descriptor = _apply(_get_own_descriptor, _object, [_from, _key]);
        if (_descriptor !== void 0 && _descriptor["enumerable"]) {
            var _value = _from[_key];
            if (!_define(_target, _key, {
                value: _value,
                writable: true,
                enumerable: true,
                configurable: true
            })) {
                throw new _type_error("cannot define copied property");
            }
        }
    }
    return _target;
}
"#;
    embedded_runtime("mercury-copy-data-properties-runtime.js", SOURCE)
}
fn prototype_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _silent_set_prototype_of(_target, _parent) {
    if (_parent === null || typeof _parent === "object" || typeof _parent === "function") {
        _apply(_set_prototype_of, _object, [_target, _parent]);
    }
    return _target;
}
"#;
    embedded_runtime("mercury-prototype-runtime.js", SOURCE)
}
fn property_key_runtime() -> Vec<Stmt> {
    // A computed key in an object literal performs exactly ToPropertyKey and,
    // unlike an assignment, never reaches the `__proto__` setter.
    const SOURCE: &str = r#"
function _to_property_key(_value) {
    return _own_keys({ [_value]: 0 })[0];
}
"#;
    embedded_runtime("mercury-property-key-runtime.js", SOURCE)
}
fn closure_env_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _with_env(_closure, _environment) {
    _closure_envs["set"](_closure, _environment);
    return _closure;
}
function _closure_env(_closure) {
    var _environment = _closure_envs["get"](_closure);
    if (_environment === void 0) {
        throw new _type_error("closure environment was not recorded");
    }
    return _environment;
}
"#;
    embedded_runtime("mercury-closure-env-runtime.js", SOURCE)
}
fn array_spread_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _array_spread(_target, _source, _index) {
    for (var _value of _source) {
        if (!_define(_target, _index, {
            value: _value,
            writable: true,
            enumerable: true,
            configurable: true
        })) {
            throw new _type_error("cannot define spread element");
        }
        _index++;
    }
    return _index;
}
"#;
    embedded_runtime("mercury-array-spread-runtime.js", SOURCE)
}
// Hermes's getTemplateObject: a frozen array of cooked strings with a frozen
// `raw` array, created once per template id. Elements are defined rather than
// assigned so setters on Object.prototype don't see them.
fn template_object_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _template_object(_id, _dup, _strings) {
    var _cached = _template_objects[_id];
    if (_cached !== void 0) {
        return _cached;
    }
    var _count = _dup ? _strings["length"] : _strings["length"] / 2;
    var _cooked_start = _dup ? 0 : _count;
    var _raw = [];
    var _cooked = [];
    for (var _index = 0; _index < _count; _index++) {
        _define(_raw, _index, {
            value: _strings[_index],
            enumerable: true
        });
        _define(_cooked, _index, {
            value: _strings[_cooked_start + _index],
            enumerable: true
        });
    }
    _define(_cooked, "raw", {
        value: _freeze(_raw)
    });
    return _template_objects[_id] = _freeze(_cooked);
}
"#;
    embedded_runtime("mercury-template-object-runtime.js", SOURCE)
}
fn private_builtin_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _ensure_object(_value, _message) {
    if (_value === null || (typeof _value !== "object" && typeof _value !== "function")) {
        throw new _type_error(_message);
    }
    return _value;
}
function _get_method(_value, _key) {
    var _method = _value[_key];
    if (_method === null || _method === void 0) return void 0;
    if (typeof _method !== "function") throw new _type_error(_key + " is not callable");
    return _method;
}
function _throw_type_error(_message) {
    throw new _type_error(_message);
}
function _throw_reference_error(_message) {
    throw new _reference_error(_message);
}
"#;
    embedded_runtime("mercury-private-builtin-runtime.js", SOURCE)
}
fn function_name_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _name_function(_function, _name) {
    _define(_function, "name", { value: _name, configurable: true });
    return _function;
}
"#;
    embedded_runtime("mercury-function-name-runtime.js", SOURCE)
}
fn class_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
function _create_class(_constructor, _superclass, _derived) {
    var _prototype_parent = _object_prototype;
    if (_derived) {
        if (_superclass === null) {
            _prototype_parent = null;
        } else {
            _set_prototype_of(_constructor, _superclass);
            _prototype_parent = _superclass["prototype"];
            if (_prototype_parent !== null && typeof _prototype_parent !== "object" &&
                typeof _prototype_parent !== "function") {
                throw new _type_error("Base class prototype is neither null nor an object");
            }
        }
    }
    var _home = _object_create(_prototype_parent);
    _define(_constructor, "prototype", {
        value: _home,
        writable: false,
        enumerable: false,
        configurable: false
    });
    _define(_home, "constructor", {
        value: _constructor,
        writable: true,
        enumerable: false,
        configurable: true
    });
    return _constructor;
}
"#;
    embedded_runtime("mercury-class-runtime.js", SOURCE)
}
fn shape_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
var _object_shapes = new _shape_map();
function _shaped_object(_value, _keys) {
    _object_shapes["set"](_value, _keys);
    return _value;
}
function _own_slot_key(_value, _slot) {
    return _object_shapes["get"](_value)[_slot];
}
"#;
    embedded_runtime("mercury-shape-runtime.js", SOURCE)
}
fn construction_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
var _recovered_functions = new _weak_set();
// A linked list of object literals rather than an array: array pushes and
// reads go through Object.prototype, where an index accessor that is itself a
// recovered function would re-enter this code.
var _new_target_stack = null;
var _external_constructor = {};
function _mark_function(_function) {
    _recovered_functions["add"](_function);
    return _function;
}
function _enter_function() {
    var _entry = _new_target_stack;
    if (_entry !== null && _entry["pending"]) {
        _entry["pending"] = false;
        return _entry["target"];
    }
    return void 0;
}
function _call_with_new_target(_function, _new_target, _this_value, _arguments_value) {
    if (_new_target === void 0) return _apply(_function, _this_value, _arguments_value);
    if (_recovered_functions["has"](_function)) {
        var _entry = { target: _new_target, pending: true, next: _new_target_stack };
        _new_target_stack = _entry;
        try {
            return _apply(_function, _this_value, _arguments_value);
        } finally {
            _new_target_stack = _entry["next"];
        }
    }
    return _reflect_construct(_function, _arguments_value, _new_target);
}
function _construct_value(_function, _this_value, _arguments_value, _external_construct) {
    if (_recovered_functions["has"](_function)) {
        var _entry = { target: _function, pending: true, next: _new_target_stack };
        _new_target_stack = _entry;
        try {
            return _apply(_function, _this_value, _arguments_value);
        } finally {
            _new_target_stack = _entry["next"];
        }
    }
    return _external_construct();
}
function _construct_spread(_function, _arguments_value) {
    if (_recovered_functions["has"](_function)) {
        var _this_value = _create_this(_function["prototype"]);
        return _select_object(_this_value, _construct_value(
            _function,
            _this_value,
            _arguments_value,
            function () { return _reflect_construct(_function, _arguments_value); }
        ));
    }
    return _reflect_construct(_function, _arguments_value);
}
function _constructor_prototype(_function) {
    if (_recovered_functions["has"](_function)) {
        return _function["prototype"];
    }
    return _external_constructor;
}
function _create_this_for_new(_function) {
    if (_recovered_functions["has"](_function)) {
        return _create_this(_function["prototype"]);
    }
    return _external_constructor;
}
function _create_this(_prototype) {
    if (_prototype === _external_constructor) return _prototype;
    if (_prototype === null || typeof _prototype === "object" || typeof _prototype === "function") {
        return _object_create(_prototype);
    }
    return _object_create(_object_prototype);
}
function _select_object(_this_value, _return_value) {
    if (_return_value !== null &&
        (typeof _return_value === "object" || typeof _return_value === "function")) {
        return _return_value;
    }
    return _this_value;
}
function _construct_result(_new_target, _this_value, _return_value) {
    return _new_target === void 0 ? _return_value : _select_object(_this_value, _return_value);
}
"#;
    embedded_runtime("mercury-construction-runtime.js", SOURCE)
}
fn suspension_runtime() -> Vec<Stmt> {
    const SOURCE: &str = r#"
// Stand-ins for %GeneratorFunction.prototype% and %GeneratorPrototype%, laid
// out as in the spec. Generator objects keep their resume function here.
var _generator_states = new _weak_map();
var _generator_create = _object["create"];
var _generator_get_prototype_of = _object["getPrototypeOf"];
var _generator_function_prototype = _generator_create(_generator_get_prototype_of(_apply));
var _generator_prototype = _generator_create(
    _generator_get_prototype_of(_generator_get_prototype_of([][_symbol["iterator"]]())));
_define(_generator_function_prototype, "prototype", {
    value: _generator_prototype,
    configurable: true
});
_define(_generator_function_prototype, _symbol["toStringTag"], {
    value: "GeneratorFunction",
    configurable: true
});
_define(_generator_prototype, "constructor", {
    value: _generator_function_prototype,
    configurable: true
});
_define(_generator_prototype, _symbol["toStringTag"], {
    value: "Generator",
    configurable: true
});
function _generator_method(_action_value) {
    return function(_value) {
        var _resume = _generator_states["get"](this);
        if (_resume === void 0) {
            throw new _type_error("Generator method called on an incompatible receiver");
        }
        return _resume(_action_value, _value);
    };
}
_define(_generator_prototype, "next", {
    value: _generator_method("next"),
    writable: true,
    configurable: true
});
_define(_generator_prototype, "return", {
    value: _generator_method("return"),
    writable: true,
    configurable: true
});
_define(_generator_prototype, "throw", {
    value: _generator_method("throw"),
    writable: true,
    configurable: true
});
function _generator_function(_function) {
    _object["setPrototypeOf"](_function, _generator_function_prototype);
    _define(_function, "prototype", {
        value: _generator_create(_generator_prototype),
        writable: true,
        enumerable: false,
        configurable: false
    });
    return _function;
}
function _generator(_init, _this_value, _arguments_value, _callee, _numeric_actions) {
    var _prototype = _callee === void 0 ? _generator_prototype : _callee["prototype"];
    if (_prototype === null || (typeof _prototype !== "object" && typeof _prototype !== "function")) {
        _prototype = _generator_prototype;
    }
    var _step = _apply(_init, _this_value, _arguments_value);
    var _done = false;
    var _started = false;
    var _running = false;
    var _iterator = _generator_create(_prototype);
    function _resume_generator(_action_value, _sent_value) {
        if (_running) throw new _type_error("Generator is already running");
        if (_done) {
            if (_action_value === "throw") throw _sent_value;
            return { value: _action_value === "return" ? _sent_value : void 0, done: true };
        }
        if (!_started) {
            _started = true;
            if (_action_value === "next") _sent_value = void 0;
        }
        _running = true;
        try {
            var _bytecode_action = !_numeric_actions ? _action_value :
                _action_value === "throw" ? 1 : _action_value === "return" ? 2 : 0;
            var _result = _step(_bytecode_action, _sent_value);
            _done = _result["done"];
            return _result;
        } catch (_error) {
            _done = true;
            throw _error;
        } finally {
            _running = false;
        }
    }
    _generator_states["set"](_iterator, _resume_generator);
    return _iterator;
}
function _spawn_async(_generator_function, _this_value, _arguments_value) {
    return new _promise(function(_resolve, _reject) {
        var _iterator = _apply(_generator_function, _this_value, _arguments_value);
        function _advance(_action_value, _sent_value) {
            var _result;
            try {
                _result = _iterator[_action_value](_sent_value);
            } catch (_error) {
                _reject(_error);
                return;
            }
            if (_result["done"]) {
                _resolve(_result["value"]);
                return;
            }
            _promise["resolve"](_result["value"])["then"](
                function(_value) { _advance("next", _value); },
                function(_error) { _advance("throw", _error); }
            );
        }
        _advance("next", void 0);
    });
}
function _ensure_object(_value, _message) {
    if (_value === null || (typeof _value !== "object" && typeof _value !== "function")) {
        throw new _type_error(_message);
    }
    return _value;
}
function _get_method(_value, _key) {
    var _method = _value[_key];
    if (_method === null || _method === void 0) return void 0;
    if (typeof _method !== "function") throw new _type_error(_key + " is not callable");
    return _method;
}
function _throw_type_error(_message) {
    throw new _type_error(_message);
}
function _throw_reference_error(_message) {
    throw new _reference_error(_message);
}
"#;
    embedded_runtime("mercury-suspension-runtime.js", SOURCE)
}
fn embedded_runtime(name: &str, source: &'static str) -> Vec<Stmt> {
    let source_map: Lrc<SourceMap> = Default::default();
    let file = source_map.new_source_file(FileName::Custom(name.into()).into(), source);
    let lexer = Lexer::new(
        Syntax::Es(Default::default()),
        EsVersion::latest(),
        StringInput::from(&*file),
        None,
    );
    let mut parser = Parser::new_from(lexer);
    parser
        .parse_script()
        .expect("embedded decompiler runtime must parse")
        .body
}
fn iterator_result(value: Expr, done: bool) -> Box<Expr> {
    b::object(vec![
        (*b::string("value"), value),
        (*b::string("done"), *b::boolean(done)),
    ])
}
fn double(value: f64) -> Box<Expr> {
    if value.is_nan() {
        b::binary(BinaryOp::Div, b::number(0.0), b::number(0.0))
    } else if value == f64::INFINITY {
        b::binary(BinaryOp::Div, b::number(1.0), b::number(0.0))
    } else if value == f64::NEG_INFINITY {
        b::binary(BinaryOp::Div, b::number(-1.0), b::number(0.0))
    } else if value == 0.0 && value.is_sign_negative() {
        b::unary(UnaryOp::Minus, b::number(0.0))
    } else {
        b::number(value)
    }
}
fn wtf8_from_utf16(units: impl IntoIterator<Item = u16>) -> Wtf8Atom {
    let mut units = units.into_iter().peekable();
    let mut bytes = Vec::new();
    while let Some(unit) = units.next() {
        let code_point = if (0xd800..=0xdbff).contains(&unit)
            && units
                .peek()
                .is_some_and(|next| (0xdc00..=0xdfff).contains(next))
        {
            let low = units.next().expect("peeked low surrogate");
            0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00)
        } else {
            u32::from(unit)
        };
        if code_point <= 0x7f {
            bytes.push(code_point as u8);
        } else if code_point <= 0x7ff {
            bytes.push((0xc0 | (code_point >> 6)) as u8);
            bytes.push((0x80 | (code_point & 0x3f)) as u8);
        } else if code_point <= 0xffff {
            bytes.push((0xe0 | (code_point >> 12)) as u8);
            bytes.push((0x80 | ((code_point >> 6) & 0x3f)) as u8);
            bytes.push((0x80 | (code_point & 0x3f)) as u8);
        } else {
            bytes.push((0xf0 | (code_point >> 18)) as u8);
            bytes.push((0x80 | ((code_point >> 12) & 0x3f)) as u8);
            bytes.push((0x80 | ((code_point >> 6) & 0x3f)) as u8);
            bytes.push((0x80 | (code_point & 0x3f)) as u8);
        }
    }
    // The branches above encode Unicode scalar values as UTF-8 and lone
    // surrogate code points as their canonical three-byte WTF-8 form.
    unsafe { Wtf8Atom::from_bytes_unchecked(&bytes) }
}
fn define_own(object: Box<Expr>, key: Box<Expr>, value: Box<Expr>, enumerable: bool) -> Vec<Stmt> {
    vec![
        b::assign(b::id("_desc"), b::empty_object()),
        b::assign(b::member(b::id("_desc"), b::string("value")), value),
        b::assign(
            b::member(b::id("_desc"), b::string("writable")),
            b::boolean(true),
        ),
        b::assign(
            b::member(b::id("_desc"), b::string("enumerable")),
            b::boolean(enumerable),
        ),
        b::assign(
            b::member(b::id("_desc"), b::string("configurable")),
            b::boolean(true),
        ),
        b::expr(b::call(b::id("_define"), vec![object, key, b::id("_desc")])),
    ]
}
fn define_accessor(
    object: Box<Expr>,
    key: Box<Expr>,
    getter: Box<Expr>,
    setter: Box<Expr>,
    enumerable: bool,
) -> Vec<Stmt> {
    vec![
        b::assign(b::id("_desc"), b::empty_object()),
        Stmt::If(IfStmt {
            span: DUMMY_SP,
            test: b::binary(BinaryOp::NotEqEq, getter.clone(), b::undefined()),
            cons: Box::new(b::assign(
                b::member(b::id("_desc"), b::string("get")),
                getter,
            )),
            alt: None,
        }),
        Stmt::If(IfStmt {
            span: DUMMY_SP,
            test: b::binary(BinaryOp::NotEqEq, setter.clone(), b::undefined()),
            cons: Box::new(b::assign(
                b::member(b::id("_desc"), b::string("set")),
                setter,
            )),
            alt: None,
        }),
        b::assign(
            b::member(b::id("_desc"), b::string("enumerable")),
            b::boolean(enumerable),
        ),
        b::assign(
            b::member(b::id("_desc"), b::string("configurable")),
            b::boolean(true),
        ),
        b::expr(b::call(b::id("_define"), vec![object, key, b::id("_desc")])),
    ]
}
fn set_pc(target: u32) -> Stmt {
    b::assign(b::id("_pc"), b::number(f64::from(target)))
}
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && !matches!(
            name,
            "default"
                | "class"
                | "var"
                | "let"
                | "const"
                | "function"
                | "return"
                | "this"
                | "super"
                | "new"
                | "delete"
                | "in"
                | "instanceof"
                | "if"
                | "else"
                | "while"
                | "for"
                | "switch"
                | "case"
                | "break"
                | "continue"
                | "throw"
                | "try"
                | "catch"
                | "finally"
                | "with"
                | "debugger"
                | "do"
                | "void"
                | "typeof"
                | "null"
                | "true"
                | "false"
                | "import"
                | "export"
                | "extends"
                | "enum"
                | "yield"
                | "await"
                | "implements"
                | "interface"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "static"
        )
}
/// Whether `name` can be declared with `var` at script scope. The script's top
/// level is sloppy and code reaches globals as properties of `_g`, so unlike
/// `valid_name` this accepts Unicode identifiers and the words reserved only in
/// strict code, such as `yield`, `await`, `let` and `public`.
fn global_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(Ident::is_valid_start)
        && chars.all(Ident::is_valid_continue)
        && !matches!(
            name,
            "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "debugger"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "function"
                | "if"
                | "import"
                | "in"
                | "instanceof"
                | "new"
                | "null"
                | "return"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typeof"
                | "var"
                | "void"
                | "while"
                | "with"
        )
}
fn binary_op(name: &str) -> Option<BinaryOp> {
    Some(match name {
        "Add" | "AddN" | "AddS" => BinaryOp::Add,
        "Sub" | "SubN" => BinaryOp::Sub,
        "Mul" | "MulN" => BinaryOp::Mul,
        "Div" | "DivN" => BinaryOp::Div,
        "Mod" => BinaryOp::Mod,
        "Greater" => BinaryOp::Gt,
        "GreaterEq" => BinaryOp::GtEq,
        "Less" => BinaryOp::Lt,
        "LessEq" => BinaryOp::LtEq,
        "Eq" => BinaryOp::EqEq,
        "Neq" => BinaryOp::NotEq,
        "StrictEq" => BinaryOp::EqEqEq,
        "StrictNeq" => BinaryOp::NotEqEq,
        "BitAnd" => BinaryOp::BitAnd,
        "BitOr" => BinaryOp::BitOr,
        "BitXor" => BinaryOp::BitXor,
        "LShift" => BinaryOp::LShift,
        "RShift" => BinaryOp::RShift,
        "URshift" | "URShift" => BinaryOp::ZeroFillRShift,
        "InstanceOf" => BinaryOp::InstanceOf,
        "IsIn" => BinaryOp::In,
        _ => return None,
    })
}
fn branch_condition(
    f: &RawFunction,
    op: &RawInstruction,
    builtins: &BuiltinIds,
) -> Result<Box<Expr>, Error> {
    let name = op.name.strip_suffix("Long").unwrap_or(&op.name);
    let name = name.strip_suffix('N').unwrap_or(name);
    if name == "JmpTypeOfIs" {
        return type_of_is_condition(f, op);
    }
    if matches!(name, "JmpBuiltinIs" | "JmpBuiltinIsNot") {
        let builtin = Some(uint(op, 1)?);
        let method = if builtin == builtins.function_prototype_apply {
            "apply"
        } else if builtin == builtins.function_prototype_call {
            "call"
        } else {
            return Err(unsupported(f, op, "unsupported builtin branch"));
        };
        let expr = b::binary(
            BinaryOp::EqEqEq,
            register(f, op, 2)?,
            b::member(
                b::member(
                    b::member(b::id("_g"), b::string("Function")),
                    b::string("prototype"),
                ),
                b::string(method),
            ),
        );
        return Ok(if name == "JmpBuiltinIsNot" {
            b::unary(UnaryOp::Bang, expr)
        } else {
            expr
        });
    }
    let a = register(f, op, 1)?;
    match name {
        "JmpTrue" => return Ok(a),
        "JmpFalse" => return Ok(b::unary(UnaryOp::Bang, a)),
        "JmpUndefined" => return Ok(b::binary(BinaryOp::EqEqEq, a, b::undefined())),
        _ => {}
    }
    let (kind, invert) = match name {
        "JGreater" => (BinaryOp::Gt, false),
        "JGreaterEqual" => (BinaryOp::GtEq, false),
        "JLess" => (BinaryOp::Lt, false),
        "JLessEqual" => (BinaryOp::LtEq, false),
        "JNotGreater" => (BinaryOp::Gt, true),
        "JNotGreaterEqual" => (BinaryOp::GtEq, true),
        "JNotLess" => (BinaryOp::Lt, true),
        "JNotLessEqual" => (BinaryOp::LtEq, true),
        "JEqual" => (BinaryOp::EqEq, false),
        "JNotEqual" => (BinaryOp::NotEq, false),
        "JStrictEqual" => (BinaryOp::EqEqEq, false),
        "JStrictNotEqual" => (BinaryOp::NotEqEq, false),
        _ => return Err(unsupported(f, op, "unsupported conditional")),
    };
    let expr = b::binary(kind, a, register(f, op, 2)?);
    Ok(if invert {
        b::unary(UnaryOp::Bang, expr)
    } else {
        expr
    })
}

fn type_of_is_condition(f: &RawFunction, op: &RawInstruction) -> Result<Box<Expr>, Error> {
    let mask = uint(op, 2)?;
    if mask & !0x1ff != 0 {
        return Err(unsupported(f, op, "invalid typeof mask"));
    }
    let mut conditions = Vec::new();
    for (bit, type_name) in [
        (0, "undefined"),
        (2, "string"),
        (3, "symbol"),
        (4, "boolean"),
        (5, "number"),
        (6, "bigint"),
        (7, "function"),
    ] {
        if mask & (1 << bit) != 0 {
            conditions.push(b::binary(
                BinaryOp::EqEqEq,
                b::unary(UnaryOp::TypeOf, register(f, op, 1)?),
                b::string(type_name),
            ));
        }
    }
    if mask & (1 << 1) != 0 {
        conditions.push(b::binary(
            BinaryOp::LogicalAnd,
            b::binary(
                BinaryOp::EqEqEq,
                b::unary(UnaryOp::TypeOf, register(f, op, 1)?),
                b::string("object"),
            ),
            b::binary(BinaryOp::NotEqEq, register(f, op, 1)?, b::null()),
        ));
    }
    if mask & (1 << 8) != 0 {
        conditions.push(b::binary(BinaryOp::EqEqEq, register(f, op, 1)?, b::null()));
    }
    Ok(conditions
        .into_iter()
        .reduce(|left, right| b::binary(BinaryOp::LogicalOr, left, right))
        .unwrap_or_else(|| b::boolean(false)))
}
