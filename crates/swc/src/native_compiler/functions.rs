//! Function pipeline, closure creation, and environment layout.
//!
//! This module owns nested function registration and compilation, parameter and
//! body scope construction, closure/environment initialization, and conversion of
//! finished instruction buffers into function metadata. Expression and statement
//! lowering are delegated to their respective modules.

use super::analysis::{
    add_binding, collect_pattern_bindings, collect_var_declarations, direct_lexical_bindings,
    directive_prologue, pattern_binds, patterns_contain_arrow, pending_body_contains_arrow,
    top_level_function_declarations,
};
use super::*;

impl Compiler {
    pub(super) fn begin_function(&mut self, start: FunctionStart) -> Result<u32, Error> {
        let FunctionStart {
            function_id,
            bindings,
            parent_scope,
            is_global,
            kind,
            strict,
            reserve,
        } = start;
        self.instructions.clear();
        self.next_register = 0;
        self.frame_size = 0;
        self.max_call_arguments = 0;
        self.next_cache = 0;
        self.labels.clear();
        self.branches.clear();
        self.frame_moves.clear();
        self.exception_handlers.clear();
        self.active_exception_regions.clear();
        self.cleanup_stack.clear();
        self.break_targets.clear();
        self.continue_targets.clear();
        self.is_global = is_global;
        self.current_function_id = function_id;
        self.current_function_kind = kind;
        self.current_function_strict = strict;
        self.current_function_resumable = false;
        self.parent_environment_register = None;
        self.base_registers = 0;
        let cache_parent_environment = parent_scope.as_ref().is_some_and(|scope| {
            std::iter::successors(Some(scope), |scope| scope.parent.as_ref()).any(|scope| {
                scope
                    .bindings
                    .values()
                    .any(|binding| binding.register.is_none())
            })
        });
        // Registers that bindings must leave free: call operands and
        // temporaries, the environment of every 255-binding chunk, the cached
        // parent environment, and one per nested lexical scope.
        let call_reserve = reserve.call_arguments.saturating_add(8);
        let environment_reserve = bindings.len().div_ceil(255).max(1)
            + usize::from(cache_parent_environment)
            + reserve.scope_registers;
        self.register_binding_budget = usize::from(u8::MAX)
            .saturating_add(1)
            .saturating_sub(call_reserve + environment_reserve);
        if self.register_bindings_disabled {
            self.register_binding_budget = 0;
        }
        let mut chunks = bindings.chunks(255);
        let first_bindings = chunks.next().unwrap_or_default().to_vec();
        let register_bindings = self.register_storage_names(&first_bindings);
        let environment_size = first_bindings
            .iter()
            .filter(|(name, _)| !register_bindings.contains(name))
            .count() as u32;
        let environment = self.alloc_register()?;
        self.environment_register = Some(environment);
        if self.version >= 98 {
            if is_global {
                self.emit(
                    "CreateTopLevelEnvironment",
                    vec![reg(environment), DecodedOperand::U32(environment_size)],
                );
            } else {
                self.emit(
                    "CreateFunctionEnvironment",
                    vec![reg(environment), DecodedOperand::U8(environment_size as u8)],
                );
            }
        } else {
            self.emit("CreateEnvironment", vec![reg(environment)]);
        }
        self.scope = Some(Rc::new(FunctionScope {
            bindings: self.build_binding_map(first_bindings, &register_bindings)?,
            parent: parent_scope,
            function_id,
            environment_register: environment,
        }));
        self.initialize_scope_bindings()?;
        for chunk in chunks {
            let _ = self.enter_lexical_scope(chunk.to_vec())?;
        }
        if cache_parent_environment {
            // A closure's parent environment is immutable for its activation.
            // Cache only that identity, never the mutable values in its slots.
            let parent = self.alloc_register()?;
            self.emit_get_environment(parent, 0)?;
            self.parent_environment_register = Some(parent);
        }
        self.base_registers = self.next_register;
        Ok(environment_size)
    }

    pub(super) fn initialize_lexical_this(&mut self) -> Result<(), Error> {
        let value = self.alloc_register()?;
        self.emit_this_load(value);
        self.emit_binding_initialization(LEXICAL_THIS_BINDING, value)?;
        self.release_register(value)
    }

    pub(super) fn emit_this_load(&mut self, output: u8) {
        if self.current_function_strict {
            self.emit("LoadParam", vec![reg(output), DecodedOperand::U8(0)]);
        } else {
            self.emit("LoadThisNS", vec![reg(output)]);
        }
    }

    pub(super) fn initialize_scope_bindings(&mut self) -> Result<(), Error> {
        let mut bindings = self
            .current_scope_bindings()?
            .values()
            .copied()
            .collect::<Vec<_>>();
        bindings.sort_by_key(|binding| {
            (
                binding.register.map(u16::from).unwrap_or(u16::MAX),
                binding.slot,
            )
        });
        let mut environment_value = None;
        for binding in bindings {
            let opcode = if binding.kind.has_tdz() {
                "LoadConstEmpty"
            } else {
                "LoadConstUndefined"
            };
            if let Some(register) = binding.register {
                self.emit(opcode, vec![reg(register)]);
                continue;
            }
            // New environment slots are already undefined. Only lexical
            // bindings need an explicit empty sentinel for their TDZ.
            if !binding.kind.has_tdz() {
                continue;
            }
            let value = if let Some((value, cached_opcode)) = environment_value
                && cached_opcode == opcode
            {
                value
            } else {
                if let Some((previous, _)) = environment_value {
                    self.release_register(previous)?;
                }
                let value = self.alloc_register()?;
                self.emit(opcode, vec![reg(value)]);
                environment_value = Some((value, opcode));
                value
            };
            let environment = self.environment_register()?;
            self.emit(
                "StoreToEnvironment",
                vec![
                    reg(environment),
                    DecodedOperand::U8(binding.slot),
                    reg(value),
                ],
            );
        }
        if let Some((value, _)) = environment_value {
            self.release_register(value)?;
        }
        Ok(())
    }

    pub(super) fn current_scope_bindings(&self) -> Result<&HashMap<String, Binding>, Error> {
        self.scope
            .as_ref()
            .map(|scope| &scope.bindings)
            .ok_or_else(|| Error::Bytecode("native compiler has no active lexical scope".into()))
    }

    pub(super) fn register_storage_names(
        &self,
        bindings: &[(String, BindingKind)],
    ) -> HashSet<String> {
        bindings
            .iter()
            .filter(|(name, _)| !self.captured_names.contains(name))
            .take(
                MAX_REGISTER_BINDINGS_PER_SCOPE.min(
                    self.register_binding_budget
                        .saturating_sub(usize::from(self.next_register)),
                ),
            )
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub(super) fn build_binding_map(
        &mut self,
        bindings: Vec<(String, BindingKind)>,
        register_bindings: &HashSet<String>,
    ) -> Result<HashMap<String, Binding>, Error> {
        if bindings.len() >= 256 {
            return Err(Error::Unsupported(
                "lexical scopes with more than 255 bindings are not supported".into(),
            ));
        }
        let binding_count = bindings.len();
        let mut environment_slot = 0usize;
        let mut result = HashMap::with_capacity(binding_count);
        for (name, kind) in bindings {
            let (slot, register) = if register_bindings.contains(&name) {
                (0, Some(self.alloc_register()?))
            } else {
                let slot = environment_slot;
                environment_slot += 1;
                (slot as u8, None)
            };
            result.insert(
                name,
                Binding {
                    slot,
                    register,
                    kind,
                },
            );
        }
        Ok(result)
    }

    pub(super) fn hoist_function_declarations(&mut self, statements: &[Stmt]) -> Result<(), Error> {
        for declaration in top_level_function_declarations(statements) {
            let name = declaration.ident.sym.to_string();
            let function_id = self.register_function(name.clone(), &declaration.function)?;
            let closure = self.emit_create_closure(function_id)?;
            self.emit_identifier_store(&name, closure)?;
            self.release_register(closure)?;
        }
        Ok(())
    }

    pub(super) fn register_function(
        &mut self,
        name: String,
        function: &Function,
    ) -> Result<u32, Error> {
        if function.is_async || function.is_generator {
            return Err(Error::Unsupported(
                "async and generator source functions are not supported by native compilation yet"
                    .into(),
            ));
        }
        let body = function.body.clone().ok_or_else(|| {
            Error::Unsupported("function declarations without bodies are not supported".into())
        })?;
        let strict = self.current_function_strict || directive_prologue(&body.stmts).1;
        self.register_pending_function(
            name,
            function
                .params
                .iter()
                .map(|parameter| parameter.pat.clone())
                .collect(),
            PendingFunctionBody::Block(body),
            NativeFunctionKind::Regular,
            strict,
        )
    }

    pub(super) fn register_accessor(
        &mut self,
        name: String,
        function: &Function,
    ) -> Result<u32, Error> {
        let body = function.body.clone().ok_or_else(|| {
            Error::Unsupported("object accessors without bodies are not supported".into())
        })?;
        let strict = self.current_function_strict || directive_prologue(&body.stmts).1;
        self.register_pending_function(
            name,
            function
                .params
                .iter()
                .map(|parameter| parameter.pat.clone())
                .collect(),
            PendingFunctionBody::Block(body),
            NativeFunctionKind::Regular,
            strict,
        )
    }

    pub(super) fn register_arrow(&mut self, arrow: &ArrowExpr) -> Result<u32, Error> {
        if arrow.is_async || arrow.is_generator {
            return Err(Error::Unsupported(
                "async and generator arrow functions are not supported by native compilation yet"
                    .into(),
            ));
        }
        let body = match &*arrow.body {
            ArrowFunctionBody::FunctionBody(body) => PendingFunctionBody::Block(body.clone()),
            ArrowFunctionBody::Expr(expression) => {
                PendingFunctionBody::Expression(expression.clone())
            }
        };
        let strict = self.current_function_strict
            || match &body {
                PendingFunctionBody::Block(block) => directive_prologue(&block.stmts).1,
                PendingFunctionBody::Expression(_) => false,
            };
        self.register_pending_function(
            String::new(),
            arrow.params.clone(),
            body,
            NativeFunctionKind::Arrow,
            strict,
        )
    }

    pub(super) fn register_pending_function(
        &mut self,
        name: String,
        params: Vec<Pat>,
        body: PendingFunctionBody,
        kind: NativeFunctionKind,
        strict: bool,
    ) -> Result<u32, Error> {
        let id = self.next_function_id;
        self.next_function_id = self
            .next_function_id
            .checked_add(1)
            .ok_or_else(|| Error::Unsupported("too many functions for HBC 96".into()))?;
        self.pending_functions.push_back(PendingFunction {
            id,
            name,
            params,
            body,
            kind,
            strict,
            parent_scope: self.scope.clone(),
        });
        Ok(id)
    }

    pub(super) fn emit_create_closure(&mut self, function_id: u32) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        let environment = self.environment_register()?;
        if let Ok(function_id) = u16::try_from(function_id) {
            self.emit(
                "CreateClosure",
                vec![
                    reg(output),
                    reg(environment),
                    DecodedOperand::U16(function_id),
                ],
            );
        } else {
            self.emit(
                "CreateClosureLongIndex",
                vec![
                    reg(output),
                    reg(environment),
                    DecodedOperand::U32(function_id),
                ],
            );
        }
        Ok(output)
    }

    /// Register-held bindings can leave too few registers for a function's
    /// temporaries. When that happens, roll back what the attempt added to the
    /// module and compile the function again with every binding in its
    /// environment, which needs only a register per environment.
    pub(super) fn compile_pending_function_with_fallback(
        &mut self,
        pending: PendingFunction,
        spec: &BytecodeSpec,
    ) -> Result<MinimalFunction, Error> {
        let strings = self.strings.len();
        let literal_values = self.literal_value_buffer.len();
        let object_keys = self.object_key_buffer.len();
        let object_shapes = self.object_shape_table.len();
        let reg_exps = self.reg_exps.len();
        let template_objects = self.template_object_ids.clone();
        let pending_functions = self.pending_functions.len();
        let next_function_id = self.next_function_id;
        let string_switch_count = self.string_switch_count;
        match self.compile_pending_function(pending.clone(), spec) {
            Err(Error::Unsupported(message)) if message == REGISTER_PRESSURE => {
                self.strings.truncate(strings);
                self.string_kinds.truncate(strings);
                self.string_ids.retain(|_, id| (*id as usize) < strings);
                self.literal_value_buffer.truncate(literal_values);
                self.object_key_buffer.truncate(object_keys);
                self.object_shape_table.truncate(object_shapes);
                self.reg_exps.truncate(reg_exps);
                self.reg_exp_ids.retain(|_, id| (*id as usize) < reg_exps);
                self.template_object_ids = template_objects;
                self.pending_functions.truncate(pending_functions);
                self.next_function_id = next_function_id;
                self.string_switch_count = string_switch_count;
                self.register_bindings_disabled = true;
                let result = self.compile_pending_function(pending, spec);
                self.register_bindings_disabled = false;
                result
            }
            result => result,
        }
    }

    pub(super) fn compile_pending_function(
        &mut self,
        pending: PendingFunction,
        spec: &BytecodeSpec,
    ) -> Result<MinimalFunction, Error> {
        let param_count = u32::try_from(pending.params.len() + 1)
            .map_err(|_| Error::Unsupported("too many function parameters".into()))?;
        let mut parameter_bindings = Vec::new();
        let simple_parameters = pending
            .params
            .iter()
            .all(|parameter| matches!(parameter, Pat::Ident(_)));
        let parameter_kind = if simple_parameters {
            BindingKind::Var
        } else {
            BindingKind::Parameter
        };
        for parameter in &pending.params {
            collect_pattern_bindings(parameter, parameter_kind, &mut parameter_bindings)?;
        }
        let mut body_bindings = Vec::new();
        let block = match &pending.body {
            PendingFunctionBody::Block(block) => Some(block),
            PendingFunctionBody::Expression(_) => None,
        };
        if let Some(body) = block {
            let mut var_names = Vec::new();
            collect_var_declarations(&body.stmts, &mut var_names)?;
            for name in var_names {
                add_binding(&mut body_bindings, name, BindingKind::Var)?;
            }
            for declaration in top_level_function_declarations(&body.stmts) {
                add_binding(
                    &mut body_bindings,
                    declaration.ident.sym.to_string(),
                    BindingKind::Var,
                )?;
            }
            for (name, kind) in direct_lexical_bindings(&body.stmts)? {
                add_binding(&mut body_bindings, name, kind)?;
            }
        }
        let arguments_is_shadowed = pending
            .params
            .iter()
            .any(|parameter| pattern_binds(parameter, "arguments"));
        let mut references = NestedFunctionReferenceFinder::default();
        pending.params.visit_with(&mut references);
        match &pending.body {
            PendingFunctionBody::Block(body) => body.stmts.visit_with(&mut references),
            PendingFunctionBody::Expression(expression) => expression.visit_with(&mut references),
        }
        let has_implicit_arguments = pending.kind == NativeFunctionKind::Regular
            && !arguments_is_shadowed
            && references.all_names.contains("arguments");
        if has_implicit_arguments {
            if simple_parameters {
                body_bindings
                    .retain(|(name, kind)| name != "arguments" || *kind != BindingKind::Var);
            }
            add_binding(
                &mut parameter_bindings,
                LEXICAL_ARGUMENTS_BINDING.into(),
                BindingKind::Var,
            )?;
        }
        let captures_this = pending.kind == NativeFunctionKind::Regular
            && (pending_body_contains_arrow(&pending.body)
                || patterns_contain_arrow(&pending.params));
        self.captured_names = references.names;
        if has_implicit_arguments && self.captured_names.contains("arguments") {
            self.captured_names.insert(LEXICAL_ARGUMENTS_BINDING.into());
        }
        if captures_this {
            self.captured_names.insert(LEXICAL_THIS_BINDING.into());
            add_binding(
                &mut parameter_bindings,
                LEXICAL_THIS_BINDING.into(),
                BindingKind::Var,
            )?;
        }
        if simple_parameters {
            for (name, kind) in body_bindings.drain(..) {
                add_binding(&mut parameter_bindings, name, kind)?;
            }
        }
        let mut call_arity = CallArityFinder::default();
        match &pending.body {
            PendingFunctionBody::Block(body) => body.stmts.visit_with(&mut call_arity),
            PendingFunctionBody::Expression(expression) => expression.visit_with(&mut call_arity),
        }
        let environment_size = self.begin_function(FunctionStart {
            function_id: pending.id,
            bindings: parameter_bindings,
            parent_scope: pending.parent_scope,
            is_global: false,
            kind: pending.kind,
            strict: pending.strict,
            reserve: SyntaxRegisterReserve {
                call_arguments: call_arity.max_arguments,
                scope_registers: call_arity.max_scope_depth + body_bindings.len().div_ceil(255),
            },
        })?;
        self.current_function_resumable = matches!(
            pending.params.as_slice(),
            [Pat::Ident(action), Pat::Ident(resume)]
                if action.id.sym.ends_with("_action") && resume.id.sym.ends_with("_resume")
        );
        if has_implicit_arguments {
            self.initialize_implicit_arguments()?;
        }
        if captures_this {
            self.initialize_lexical_this()?;
        }
        for (index, parameter) in pending.params.iter().enumerate() {
            if let Pat::Rest(rest) = parameter {
                if index + 1 != pending.params.len() {
                    return Err(Error::Unsupported(
                        "a rest parameter must be the final parameter".into(),
                    ));
                }
                let start = self.alloc_register()?;
                self.emit_number(start, index as f64);
                let value = self.emit_builtin_call("copyRestArgs", &[start])?;
                self.compile_pattern_initialization(&rest.arg, value)?;
                self.release_register(value)?;
                self.release_register(start)?;
            } else {
                let value = self.alloc_register()?;
                let parameter_index = index + 1;
                if let Ok(parameter_index) = u8::try_from(parameter_index) {
                    self.emit(
                        "LoadParam",
                        vec![reg(value), DecodedOperand::U8(parameter_index)],
                    );
                } else {
                    self.emit(
                        "LoadParamLong",
                        vec![reg(value), DecodedOperand::U32(parameter_index as u32)],
                    );
                }
                self.compile_pattern_initialization(parameter, value)?;
                self.release_register(value)?;
            }
        }
        if !simple_parameters && !body_bindings.is_empty() {
            self.enter_function_body_scope(body_bindings)?;
        }
        match &pending.body {
            PendingFunctionBody::Block(body) => {
                self.hoist_function_declarations(&body.stmts)?;
                let (directive_count, _) = directive_prologue(&body.stmts);
                for statement in &body.stmts[directive_count..] {
                    if !matches!(statement, Stmt::Decl(Decl::Fn(_))) {
                        self.compile_statement(statement)?;
                    }
                    debug_assert_eq!(self.next_register, self.base_registers);
                }
            }
            PendingFunctionBody::Expression(expression) => {
                let value = self.compile_expression(expression)?;
                self.emit_final_value("Ret", value);
                self.release_register(value)?;
            }
        }
        self.emit_implicit_return()?;
        self.finish_function(pending.name, param_count, environment_size, spec)
    }

    pub(super) fn enter_function_body_scope(
        &mut self,
        bindings: Vec<(String, BindingKind)>,
    ) -> Result<(), Error> {
        let outer_scope = self
            .scope
            .clone()
            .ok_or_else(|| Error::Bytecode("native compiler has no parameter scope".into()))?;
        let outer_environment = self.environment_register()?;
        let copies = bindings
            .iter()
            .filter_map(|(name, kind)| {
                if *kind != BindingKind::Var {
                    return None;
                }
                let source = outer_scope.bindings.get(name).copied().or_else(|| {
                    (name == "arguments")
                        .then(|| outer_scope.bindings.get(LEXICAL_ARGUMENTS_BINDING).copied())
                        .flatten()
                });
                source.map(|binding| (name.clone(), binding))
            })
            .collect::<Vec<_>>();

        // Environment slot operands are eight bits wide. Keep one logical
        // function-body scope as a chain of physical environments when a
        // recovered function contains more bindings than one can hold.
        for chunk in bindings.chunks(255) {
            let _ = self.enter_lexical_scope(chunk.to_vec())?;
        }
        for (name, source) in copies {
            let value = self.alloc_register()?;
            if let Some(register) = source.register {
                self.emit("Mov", vec![reg(value), reg(register)]);
            } else {
                self.emit(
                    "LoadFromEnvironment",
                    vec![
                        reg(value),
                        reg(outer_environment),
                        DecodedOperand::U8(source.slot),
                    ],
                );
            }
            self.emit_binding_initialization(&name, value)?;
            self.release_register(value)?;
        }
        self.base_registers = self.next_register;
        Ok(())
    }

    pub(super) fn initialize_implicit_arguments(&mut self) -> Result<(), Error> {
        let value = self.alloc_register()?;
        self.emit("LoadConstUndefined", vec![reg(value)]);
        let opcode = self.strict_or_loose_opcode("ReifyArguments");
        self.emit(&opcode, vec![reg(value)]);
        self.emit_binding_initialization(LEXICAL_ARGUMENTS_BINDING, value)?;
        self.release_register(value)
    }

    pub(super) fn emit_implicit_return(&mut self) -> Result<(), Error> {
        let end_is_targeted = self
            .labels
            .iter()
            .flatten()
            .any(|label| *label == self.instructions.len());
        if !end_is_targeted
            && self
                .instructions
                .last()
                .is_some_and(|instruction| matches!(instruction.name.as_str(), "Ret" | "Throw"))
        {
            return Ok(());
        }
        let result = self.alloc_register()?;
        self.emit("LoadConstUndefined", vec![reg(result)]);
        self.emit("Ret", vec![reg(result)]);
        self.release_register(result)
    }

    pub(super) fn finish_function(
        &mut self,
        name: String,
        param_count: u32,
        environment_size: u32,
        spec: &BytecodeSpec,
    ) -> Result<MinimalFunction, Error> {
        if !self.active_exception_regions.is_empty() || !self.cleanup_stack.is_empty() {
            return Err(Error::Bytecode(
                "native compiler finished with an active exception context".into(),
            ));
        }
        // Reserve caller metadata plus the largest outgoing argument area
        // (including `this`) at the end of a function frame.
        let caller_extra_registers = if self.version >= 98 {
            CALLER_EXTRA_REGISTERS_HBC98
        } else {
            CALLER_EXTRA_REGISTERS_HBC96
        };
        let frame_size = if self.max_call_arguments == 0 {
            self.frame_size.max(1)
        } else {
            self.frame_size
                .checked_add(caller_extra_registers)
                .and_then(|size| size.checked_add(self.max_call_arguments))
                .ok_or_else(|| {
                    Error::Unsupported("script needs an HBC frame larger than u16".into())
                })?
        };
        self.propagate_register_copies(spec)?;
        self.coalesce_register_moves(spec)?;
        self.resolve_frame_moves(frame_size)?;
        self.resolve_branches(spec)?;
        let exception_handlers = self.resolve_exception_handlers()?;
        Ok(MinimalFunction {
            name,
            param_count,
            frame_size: u32::from(frame_size),
            environment_size,
            prohibit_invoke: self.current_function_kind.prohibit_invoke(),
            strict_mode: self.current_function_strict,
            exception_handlers,
            instructions: std::mem::take(&mut self.instructions),
            trailing_tables: std::mem::take(&mut self.string_switch_bytes),
        })
    }
}
