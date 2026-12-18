//! Statement, control-flow, exception-cleanup, and destructuring compilation.
//!
//! This module owns source statement lowering. It uses the expression, scope,
//! emission, and backend facilities in the parent compiler module, while keeping
//! control-flow shapes and cleanup-region mechanics out of the central pipeline.

use super::analysis::{
    add_binding, collect_pattern_bindings, declaration_bindings, direct_lexical_bindings,
};
use super::*;

impl Compiler {
    pub(super) fn compile_statement(&mut self, statement: &Stmt) -> Result<(), Error> {
        match statement {
            Stmt::Empty(_) => Ok(()),
            Stmt::Debugger(_) => {
                self.emit("Debugger", vec![]);
                Ok(())
            }
            Stmt::Expr(statement) => {
                if let Expr::Assign(assignment) = &*statement.expr
                    && assignment.op == AssignOp::Assign
                    && let AssignTarget::Simple(SimpleAssignTarget::Ident(identifier)) =
                        &assignment.left
                {
                    let value = self.compile_expression(&assignment.right)?;
                    self.redirect_definition_on_store = true;
                    let stored = self.emit_identifier_store(identifier.id.sym.as_ref(), value);
                    self.redirect_definition_on_store = false;
                    stored?;
                    self.release_register(value)
                } else {
                    let result = self.compile_expression(&statement.expr)?;
                    self.release_register(result)
                }
            }
            Stmt::Block(block) => self.compile_block(block),
            Stmt::Decl(Decl::Var(declaration)) => self.compile_var_declaration(declaration),
            Stmt::Decl(Decl::Fn(_)) => Err(Error::Unsupported(
                "function declarations inside blocks are not supported by native compilation yet"
                    .into(),
            )),
            Stmt::Return(statement) => {
                if self.is_global {
                    return Err(Error::Unsupported("return outside a function".into()));
                }
                let value = if let Some(argument) = &statement.arg {
                    self.compile_expression(argument)?
                } else {
                    let value = self.alloc_register()?;
                    self.emit("LoadConstUndefined", vec![reg(value)]);
                    value
                };
                self.compile_cleanups_to_depth(0)?;
                self.emit_final_value("Ret", value);
                self.release_register(value)
            }
            Stmt::If(statement) => self.compile_if(statement),
            Stmt::While(statement) => self.compile_while(statement),
            Stmt::DoWhile(statement) => self.compile_do_while(statement),
            Stmt::For(statement) => self.compile_for(statement),
            Stmt::ForIn(statement) => self.compile_for_in(statement),
            Stmt::ForOf(statement) => self.compile_for_of(statement),
            Stmt::Switch(statement) => self.compile_switch(statement),
            Stmt::Try(statement) => self.compile_try(statement),
            Stmt::Throw(statement) => {
                let value = self.compile_expression(&statement.arg)?;
                self.emit_final_value("Throw", value);
                self.release_register(value)
            }
            Stmt::Break(statement) => {
                if statement.label.is_some() {
                    return Err(Error::Unsupported(
                        "labeled break is not supported by native compilation yet".into(),
                    ));
                }
                let target =
                    self.break_targets.last().copied().ok_or_else(|| {
                        Error::Unsupported("break outside a loop or switch".into())
                    })?;
                self.compile_cleanups_to_depth(target.cleanup_depth)?;
                self.emit_branch("JmpLong", target.label, None);
                Ok(())
            }
            Stmt::Continue(statement) => {
                if statement.label.is_some() {
                    return Err(Error::Unsupported(
                        "labeled continue is not supported by native compilation yet".into(),
                    ));
                }
                let target = self
                    .continue_targets
                    .last()
                    .copied()
                    .ok_or_else(|| Error::Unsupported("continue outside a loop".into()))?;
                self.compile_cleanups_to_depth(target.cleanup_depth)?;
                self.emit_branch("JmpLong", target.label, None);
                Ok(())
            }
            other => Err(unsupported_statement(other)),
        }
    }

    pub(super) fn compile_block(&mut self, block: &BlockStmt) -> Result<(), Error> {
        let bindings = direct_lexical_bindings(&block.stmts)?;
        if bindings.is_empty() {
            for statement in &block.stmts {
                self.compile_statement(statement)?;
            }
            return Ok(());
        }

        let (previous_scope, previous_environment, environment) =
            self.enter_lexical_scope(bindings)?;
        for statement in &block.stmts {
            self.compile_statement(statement)?;
        }
        self.leave_lexical_scope(previous_scope, previous_environment, environment)
    }

    pub(super) fn enter_lexical_scope(
        &mut self,
        bindings: Vec<(String, BindingKind)>,
    ) -> Result<(Option<Rc<FunctionScope>>, u8, u8), Error> {
        let previous_scope = self.scope.clone();
        let previous_environment = self.environment_register()?;
        if bindings.len() >= 256 {
            return Err(Error::Unsupported(
                "lexical scopes with more than 255 bindings are not supported".into(),
            ));
        }
        let register_bindings = self.register_storage_names(&bindings);
        let slot_count = bindings
            .iter()
            .filter(|(name, _)| !register_bindings.contains(name))
            .count() as u32;
        let environment = self.alloc_register()?;
        let opcode = if self.version >= 98 {
            "CreateEnvironment"
        } else {
            "CreateInnerEnvironment"
        };
        self.emit(
            opcode,
            vec![
                reg(environment),
                reg(previous_environment),
                DecodedOperand::U32(slot_count),
            ],
        );
        self.scope = Some(Rc::new(FunctionScope {
            bindings: self.build_binding_map(bindings, &register_bindings)?,
            parent: previous_scope.clone(),
            function_id: self.current_function_id,
            environment_register: environment,
        }));
        self.environment_register = Some(environment);
        self.initialize_scope_bindings()?;
        Ok((previous_scope, previous_environment, environment))
    }

    pub(super) fn leave_lexical_scope(
        &mut self,
        previous_scope: Option<Rc<FunctionScope>>,
        previous_environment: u8,
        environment: u8,
    ) -> Result<(), Error> {
        self.scope = previous_scope;
        self.environment_register = Some(previous_environment);
        if self.next_register <= u16::from(environment) {
            return Err(Error::Bytecode(
                "native compiler lexical register allocation became unbalanced".into(),
            ));
        }
        self.next_register = u16::from(environment);
        Ok(())
    }

    pub(super) fn compile_if(
        &mut self,
        statement: &swc_core::ecma::ast::IfStmt,
    ) -> Result<(), Error> {
        let alternative = self.new_label();
        let end = statement.alt.as_ref().map(|_| self.new_label());
        let test = self.compile_expression(&statement.test)?;
        self.emit_branch("JmpFalseLong", alternative, Some(test));
        self.release_register(test)?;
        self.compile_statement(&statement.cons)?;
        if let Some(end) = end {
            self.emit_branch("JmpLong", end, None);
        }
        self.mark_label(alternative)?;
        if let Some(alternative) = &statement.alt {
            self.compile_statement(alternative)?;
            self.mark_label(end.expect("alternative has an end label"))?;
        }
        Ok(())
    }

    pub(super) fn compile_while(
        &mut self,
        statement: &swc_core::ecma::ast::WhileStmt,
    ) -> Result<(), Error> {
        if !self.current_function_resumable
            && let Some(dispatcher) = parse_decompiled_dispatcher(statement)
        {
            return self.compile_decompiled_dispatcher(dispatcher);
        }
        let condition = self.new_label();
        let end = self.new_label();
        self.mark_label(condition)?;
        let test = self.compile_expression(&statement.test)?;
        self.emit_branch("JmpFalseLong", end, Some(test));
        self.release_register(test)?;
        let cleanup_depth = self.cleanup_stack.len();
        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth,
        });
        self.continue_targets.push(ControlTarget {
            label: condition,
            cleanup_depth,
        });
        self.compile_statement(&statement.body)?;
        self.continue_targets.pop();
        self.break_targets.pop();
        self.emit_branch("JmpLong", condition, None);
        self.mark_label(end)
    }

    pub(super) fn compile_decompiled_dispatcher(
        &mut self,
        dispatcher: DecompiledDispatcher<'_>,
    ) -> Result<(), Error> {
        let labels = dispatcher
            .cases
            .iter()
            .map(|_| self.new_label())
            .collect::<Vec<_>>();
        for (index, case) in dispatcher.cases.iter().enumerate() {
            self.mark_label(labels[index])?;
            for statement in case.body {
                self.compile_statement(statement)?;
            }
            match case.terminator {
                DecompiledDispatcherTerminator::Jump(target) => {
                    if target != index + 1 {
                        self.emit_branch("JmpLong", labels[target], None);
                    }
                }
                DecompiledDispatcherTerminator::Branch {
                    test,
                    negate,
                    target,
                    fallthrough,
                } => {
                    let condition = self.compile_expression(test)?;
                    self.emit_branch(
                        if negate {
                            "JmpFalseLong"
                        } else {
                            "JmpTrueLong"
                        },
                        labels[target],
                        Some(condition),
                    );
                    self.release_register(condition)?;
                    if fallthrough != index + 1 {
                        self.emit_branch("JmpLong", labels[fallthrough], None);
                    }
                }
                DecompiledDispatcherTerminator::Terminal => {}
            }
        }
        Ok(())
    }

    pub(super) fn compile_do_while(
        &mut self,
        statement: &swc_core::ecma::ast::DoWhileStmt,
    ) -> Result<(), Error> {
        let body = self.new_label();
        let condition = self.new_label();
        let end = self.new_label();
        self.mark_label(body)?;
        let cleanup_depth = self.cleanup_stack.len();
        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth,
        });
        self.continue_targets.push(ControlTarget {
            label: condition,
            cleanup_depth,
        });
        self.compile_statement(&statement.body)?;
        self.continue_targets.pop();
        self.break_targets.pop();
        self.mark_label(condition)?;
        let test = self.compile_expression(&statement.test)?;
        self.emit_branch("JmpTrueLong", body, Some(test));
        self.release_register(test)?;
        self.mark_label(end)
    }

    pub(super) fn compile_for(
        &mut self,
        statement: &swc_core::ecma::ast::ForStmt,
    ) -> Result<(), Error> {
        if let Some(VarDeclOrExpr::VarDecl(declaration)) = &statement.init
            && declaration.kind != VarDeclKind::Var
        {
            let bindings = declaration_bindings(declaration)?;
            let (previous_scope, parent_environment, iteration_environment) =
                self.enter_lexical_scope(bindings)?;
            self.compile_var_declaration(declaration)?;
            let iteration_bindings = self.sorted_current_bindings()?;
            self.compile_for_loop(
                statement,
                Some((
                    parent_environment,
                    iteration_environment,
                    &iteration_bindings,
                )),
            )?;
            return self.leave_lexical_scope(
                previous_scope,
                parent_environment,
                iteration_environment,
            );
        }

        if let Some(initializer) = &statement.init {
            match initializer {
                VarDeclOrExpr::VarDecl(declaration) => {
                    self.compile_var_declaration(declaration)?;
                }
                VarDeclOrExpr::Expr(expression) => {
                    let value = self.compile_expression(expression)?;
                    self.release_register(value)?;
                }
            }
        }
        self.compile_for_loop(statement, None)
    }

    pub(super) fn compile_for_loop(
        &mut self,
        statement: &swc_core::ecma::ast::ForStmt,
        iteration_scope: Option<(u8, u8, &[Binding])>,
    ) -> Result<(), Error> {
        let condition = self.new_label();
        let update = self.new_label();
        let end = self.new_label();
        self.mark_label(condition)?;
        if let Some(test) = &statement.test {
            let value = self.compile_expression(test)?;
            self.emit_branch("JmpFalseLong", end, Some(value));
            self.release_register(value)?;
        }
        let cleanup_depth = self.cleanup_stack.len();
        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth,
        });
        self.continue_targets.push(ControlTarget {
            label: update,
            cleanup_depth,
        });
        self.compile_statement(&statement.body)?;
        self.continue_targets.pop();
        self.break_targets.pop();
        self.mark_label(update)?;
        if let Some((parent_environment, iteration_environment, bindings)) = iteration_scope {
            self.clone_iteration_environment(parent_environment, iteration_environment, bindings)?;
        }
        if let Some(update) = &statement.update {
            let value = self.compile_expression(update)?;
            self.release_register(value)?;
        }
        self.emit_branch("JmpLong", condition, None);
        self.mark_label(end)
    }

    pub(super) fn compile_for_in(
        &mut self,
        statement: &swc_core::ecma::ast::ForInStmt,
    ) -> Result<(), Error> {
        let lexical_bindings = match &statement.left {
            ForHead::VarDecl(declaration) if declaration.kind != VarDeclKind::Var => {
                Some(declaration_bindings(declaration)?)
            }
            _ => None,
        };
        if let ForHead::VarDecl(declaration) = &statement.left
            && (declaration.decls.len() != 1 || declaration.decls[0].init.is_some())
        {
            return Err(Error::Unsupported(
                "for-in declarations require one uninitialized binding".into(),
            ));
        }

        // The right-hand expression is evaluated before a lexical loop binding
        // enters scope.
        let object = self.compile_expression(&statement.right)?;
        let lexical_scope = if let Some(bindings) = lexical_bindings {
            let (previous_scope, parent_environment, iteration_environment) =
                self.enter_lexical_scope(bindings)?;
            let iteration_bindings = self.sorted_current_bindings()?;
            Some((
                previous_scope,
                parent_environment,
                iteration_environment,
                iteration_bindings,
            ))
        } else {
            None
        };

        let list = self.alloc_register()?;
        let index = self.alloc_register()?;
        let size = self.alloc_register()?;
        let property = self.alloc_register()?;
        let next = self.new_label();
        let advance = self.new_label();
        let end = self.new_label();

        self.emit(
            "GetPNameList",
            vec![reg(list), reg(object), reg(index), reg(size)],
        );
        self.emit_branch("JmpUndefinedLong", end, Some(list));
        self.mark_label(next)?;
        self.emit(
            "GetNextPName",
            vec![reg(property), reg(list), reg(object), reg(index), reg(size)],
        );
        self.emit_branch("JmpUndefinedLong", end, Some(property));
        self.compile_for_iteration_head(&statement.left, property)?;

        let cleanup_depth = self.cleanup_stack.len();
        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth,
        });
        self.continue_targets.push(ControlTarget {
            label: advance,
            cleanup_depth,
        });
        self.compile_statement(&statement.body)?;
        self.continue_targets.pop();
        self.break_targets.pop();

        self.mark_label(advance)?;
        if let Some((_, parent_environment, iteration_environment, bindings)) = &lexical_scope {
            self.reset_iteration_environment(
                *parent_environment,
                *iteration_environment,
                bindings,
            )?;
        }
        self.emit_branch("JmpLong", next, None);
        self.mark_label(end)?;

        self.release_register(property)?;
        self.release_register(size)?;
        self.release_register(index)?;
        self.release_register(list)?;
        if let Some((previous_scope, parent_environment, iteration_environment, _)) = lexical_scope
        {
            self.leave_lexical_scope(previous_scope, parent_environment, iteration_environment)?;
        }
        self.release_register(object)
    }

    pub(super) fn compile_for_iteration_head(
        &mut self,
        head: &ForHead,
        value: u8,
    ) -> Result<(), Error> {
        match head {
            ForHead::VarDecl(declaration) => {
                self.compile_pattern_initialization(&declaration.decls[0].name, value)
            }
            ForHead::Pat(pattern) => self.compile_assignment_pattern(pattern, value),
            ForHead::UsingDecl(_) => Err(Error::Unsupported(
                "using declarations in iteration loops are not supported by native compilation yet"
                    .into(),
            )),
        }
    }

    pub(super) fn compile_for_of(
        &mut self,
        statement: &swc_core::ecma::ast::ForOfStmt,
    ) -> Result<(), Error> {
        if statement.is_await {
            return Err(Error::Unsupported(
                "for-await-of statements are not supported by native compilation yet".into(),
            ));
        }
        let lexical_bindings = match &statement.left {
            ForHead::VarDecl(declaration) if declaration.kind != VarDeclKind::Var => {
                Some(declaration_bindings(declaration)?)
            }
            _ => None,
        };
        if let ForHead::VarDecl(declaration) = &statement.left
            && (declaration.decls.len() != 1 || declaration.decls[0].init.is_some())
        {
            return Err(Error::Unsupported(
                "for-of declarations require one uninitialized binding".into(),
            ));
        }

        let source = self.compile_expression(&statement.right)?;
        let lexical_scope = if let Some(bindings) = lexical_bindings {
            let (previous_scope, parent_environment, iteration_environment) =
                self.enter_lexical_scope(bindings)?;
            let iteration_bindings = self.sorted_current_bindings()?;
            Some((
                previous_scope,
                parent_environment,
                iteration_environment,
                iteration_bindings,
            ))
        } else {
            None
        };

        let iterator = self.alloc_register()?;
        let value = self.alloc_register()?;
        self.emit("IteratorBegin", vec![reg(iterator), reg(source)]);

        let next = self.new_label();
        let advance = self.new_label();
        let close_on_exception = self.new_label();
        let end = self.new_label();
        self.mark_label(next)?;
        self.emit("IteratorNext", vec![reg(value), reg(iterator), reg(source)]);
        self.emit_branch("JmpUndefinedLong", end, Some(iterator));

        let exception_depth = self.active_exception_regions.len();
        self.begin_exception_region(close_on_exception)?;
        let outer_cleanup_depth = self.cleanup_stack.len();
        self.cleanup_stack
            .push(CleanupContext::Iterator(IteratorCleanupContext {
                iterator,
                exception_depth,
            }));
        self.compile_for_iteration_head(&statement.left, value)?;

        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth: outer_cleanup_depth,
        });
        self.continue_targets.push(ControlTarget {
            label: advance,
            cleanup_depth: self.cleanup_stack.len(),
        });
        self.compile_statement(&statement.body)?;
        self.continue_targets.pop();
        self.break_targets.pop();
        let cleanup = self
            .cleanup_stack
            .pop()
            .ok_or_else(|| Error::Bytecode("missing iterator cleanup context".into()))?;
        if !matches!(cleanup, CleanupContext::Iterator(_)) {
            return Err(Error::Bytecode("invalid iterator cleanup context".into()));
        }
        self.end_exception_region()?;

        self.mark_label(advance)?;
        if let Some((_, parent_environment, iteration_environment, bindings)) = &lexical_scope {
            self.reset_iteration_environment(
                *parent_environment,
                *iteration_environment,
                bindings,
            )?;
        }
        self.emit_branch("JmpLong", next, None);

        self.mark_label(close_on_exception)?;
        let exception = self.alloc_register()?;
        self.emit("Catch", vec![reg(exception)]);
        self.emit("IteratorClose", vec![reg(iterator), DecodedOperand::U8(1)]);
        self.emit("Throw", vec![reg(exception)]);
        self.release_register(exception)?;

        self.mark_label(end)?;
        self.release_register(value)?;
        self.release_register(iterator)?;
        if let Some((previous_scope, parent_environment, iteration_environment, _)) = lexical_scope
        {
            self.leave_lexical_scope(previous_scope, parent_environment, iteration_environment)?;
        }
        self.release_register(source)
    }

    pub(super) fn compile_assignment_pattern(
        &mut self,
        pattern: &Pat,
        value: u8,
    ) -> Result<(), Error> {
        match pattern {
            Pat::Ident(identifier) => self.emit_identifier_store(identifier.id.sym.as_ref(), value),
            Pat::Expr(expression) => self.compile_assignment_target_value(expression, value),
            _ => Err(Error::Unsupported(
                "destructuring iteration assignment targets are not supported by native compilation yet"
                    .into(),
            )),
        }
    }

    pub(super) fn compile_assignment_target_value(
        &mut self,
        target: &Expr,
        value: u8,
    ) -> Result<(), Error> {
        match target {
            Expr::Ident(identifier) => self.emit_identifier_store(identifier.sym.as_ref(), value),
            Expr::Member(member) => {
                let object = self.compile_expression(&member.obj)?;
                match &member.prop {
                    MemberProp::Ident(property) => {
                        self.emit_put_by_id(object, value, property.sym.as_ref())?;
                    }
                    MemberProp::Computed(property) => {
                        let key = self.compile_expression(&property.expr)?;
                        self.emit_put_by_val(object, key, value);
                        self.release_register(key)?;
                    }
                    MemberProp::PrivateName(_) => {
                        return Err(Error::Unsupported(
                            "private iteration targets are not supported by native compilation yet"
                                .into(),
                        ));
                    }
                }
                self.release_register(object)
            }
            Expr::Paren(parenthesized) => {
                self.compile_assignment_target_value(&parenthesized.expr, value)
            }
            _ => Err(Error::Unsupported(
                "this iteration assignment target is not supported by native compilation yet"
                    .into(),
            )),
        }
    }

    pub(super) fn compile_switch(
        &mut self,
        statement: &swc_core::ecma::ast::SwitchStmt,
    ) -> Result<(), Error> {
        let discriminant = self.compile_expression(&statement.discriminant)?;
        let labels = statement
            .cases
            .iter()
            .map(|_| self.new_label())
            .collect::<Vec<_>>();
        let end = self.new_label();
        let default = statement
            .cases
            .iter()
            .position(|case| case.test.is_none())
            .map_or(end, |index| labels[index]);

        let emit_string_switch = self.version >= 98
            && !matches!(&*statement.discriminant, Expr::Lit(_))
            && statement
                .cases
                .iter()
                .filter(|case| case.test.is_some())
                .count()
                >= 10
            && {
                // Hermes lowers to StringSwitchImm only when every case test
                // is a distinct string literal.
                let mut seen = HashSet::new();
                let mut cases = Vec::new();
                let mut qualifies = true;
                for (case, label) in statement.cases.iter().zip(labels.iter().copied()) {
                    let Some(test) = &case.test else { continue };
                    let Expr::Lit(Lit::Str(string)) = &**test else {
                        qualifies = false;
                        break;
                    };
                    let value = match string.value.as_str() {
                        Some(value) => HbcString::from(value),
                        None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
                    };
                    if !seen.insert(value.clone()) {
                        qualifies = false;
                        break;
                    }
                    let id = self.intern(value, StringKind::String)?;
                    cases.push((id, label));
                }
                if qualifies {
                    self.emit(
                        "StringSwitchImm",
                        vec![
                            reg(discriminant),
                            DecodedOperand::U32(self.string_switch_count),
                            DecodedOperand::U32(0),
                            DecodedOperand::I32(0),
                            DecodedOperand::U32(cases.len() as u32),
                        ],
                    );
                    self.pending_string_switches.push(PendingStringSwitchTable {
                        default_label: default,
                        cases,
                    });
                    self.string_switch_count += 1;
                }
                qualifies
            };
        if emit_string_switch {
            self.release_register(discriminant)?;
        } else {
            for (case, label) in statement.cases.iter().zip(labels.iter().copied()) {
                let Some(test) = &case.test else {
                    continue;
                };
                let comparison = self.compile_expression(test)?;
                self.emit(
                    "StrictEq",
                    vec![reg(comparison), reg(discriminant), reg(comparison)],
                );
                self.emit_branch("JmpTrueLong", label, Some(comparison));
                self.release_register(comparison)?;
            }
            self.release_register(discriminant)?;
            self.emit_branch("JmpLong", default, None);
        }

        self.break_targets.push(ControlTarget {
            label: end,
            cleanup_depth: self.cleanup_stack.len(),
        });
        for (case, label) in statement.cases.iter().zip(labels) {
            self.mark_label(label)?;
            for consequent in &case.cons {
                self.compile_statement(consequent)?;
            }
        }
        self.break_targets.pop();
        self.mark_label(end)
    }

    pub(super) fn compile_try(
        &mut self,
        statement: &swc_core::ecma::ast::TryStmt,
    ) -> Result<(), Error> {
        let after = self.new_label();
        let catch_target = statement.handler.as_ref().map(|_| self.new_label());
        let exceptional_finally = statement.finalizer.as_ref().map(|_| self.new_label());
        let normal_finally = statement.finalizer.as_ref().map(|_| self.new_label());
        let exception_depth = self.active_exception_regions.len();
        let finally_context = statement
            .finalizer
            .as_ref()
            .map(|block| -> Result<FinallyContext, Error> {
                Ok(FinallyContext {
                    block: block.clone(),
                    exception_depth,
                    scope: self.scope.clone(),
                    environment_register: self.environment_register()?,
                })
            })
            .transpose()?;
        if let Some(context) = &finally_context {
            self.cleanup_stack
                .push(CleanupContext::Finally(context.clone()));
        }

        let try_handler = catch_target
            .or(exceptional_finally)
            .ok_or_else(|| Error::Bytecode("try statement has no handler or finalizer".into()))?;
        self.begin_exception_region(try_handler)?;
        self.compile_block(&statement.block)?;
        self.end_exception_region()?;
        self.emit_branch("JmpLong", normal_finally.unwrap_or(after), None);

        if let (Some(target), Some(handler)) = (catch_target, &statement.handler) {
            self.mark_label(target)?;
            let exception = self.alloc_register()?;
            self.emit("Catch", vec![reg(exception)]);
            if let Some(target) = exceptional_finally {
                self.begin_exception_region(target)?;
            }
            self.compile_catch_clause(handler, exception)?;
            if exceptional_finally.is_some() {
                self.end_exception_region()?;
            }
            self.release_register(exception)?;
            self.emit_branch("JmpLong", normal_finally.unwrap_or(after), None);
        }

        if let Some(context) = finally_context {
            let popped = self
                .cleanup_stack
                .pop()
                .ok_or_else(|| Error::Bytecode("missing finally context".into()))?;
            let CleanupContext::Finally(popped) = popped else {
                return Err(Error::Bytecode("invalid finally cleanup context".into()));
            };
            debug_assert_eq!(popped.exception_depth, context.exception_depth);

            self.mark_label(normal_finally.expect("finally has a normal target"))?;
            self.compile_finally_context(&context, self.cleanup_stack.len())?;
            self.emit_branch("JmpLong", after, None);

            self.mark_label(exceptional_finally.expect("finally has an exception target"))?;
            let exception = self.alloc_register()?;
            self.emit("Catch", vec![reg(exception)]);
            self.compile_finally_context(&context, self.cleanup_stack.len())?;
            self.emit("Throw", vec![reg(exception)]);
            self.release_register(exception)?;
        }

        self.mark_label(after)
    }

    pub(super) fn compile_catch_clause(
        &mut self,
        handler: &swc_core::ecma::ast::CatchClause,
        exception: u8,
    ) -> Result<(), Error> {
        let Some(parameter) = &handler.param else {
            return self.compile_block(&handler.body);
        };
        let mut bindings = Vec::new();
        collect_pattern_bindings(parameter, BindingKind::Let, &mut bindings)?;
        for (name, kind) in direct_lexical_bindings(&handler.body.stmts)? {
            add_binding(&mut bindings, name, kind)?;
        }
        let (previous_scope, previous_environment, environment) =
            self.enter_lexical_scope(bindings)?;
        self.compile_pattern_initialization(parameter, exception)?;
        for statement in &handler.body.stmts {
            self.compile_statement(statement)?;
        }
        self.leave_lexical_scope(previous_scope, previous_environment, environment)
    }

    pub(super) fn begin_exception_region(&mut self, target: usize) -> Result<(), Error> {
        let start = self.new_label();
        self.mark_label(start)?;
        self.active_exception_regions.push(ActiveExceptionRegion {
            start: Some(start),
            target,
        });
        Ok(())
    }

    pub(super) fn end_exception_region(&mut self) -> Result<(), Error> {
        let region = self
            .active_exception_regions
            .pop()
            .ok_or_else(|| Error::Bytecode("missing active exception region".into()))?;
        if let Some(start) = region.start {
            let end = self.new_label();
            self.mark_label(end)?;
            self.push_exception_segment(start, end, region.target)?;
        }
        Ok(())
    }

    pub(super) fn pause_exception_regions(&mut self, depth: usize) -> Result<Vec<usize>, Error> {
        if depth > self.active_exception_regions.len() {
            return Err(Error::Bytecode("invalid exception-region depth".into()));
        }
        let paused = (depth..self.active_exception_regions.len())
            .filter(|index| self.active_exception_regions[*index].start.is_some())
            .collect::<Vec<_>>();
        if paused.is_empty() {
            return Ok(paused);
        }
        let end = self.new_label();
        self.mark_label(end)?;
        for index in paused.iter().rev().copied() {
            let region = &mut self.active_exception_regions[index];
            let start = region.start.take().expect("selected active region");
            let target = region.target;
            self.push_exception_segment(start, end, target)?;
        }
        Ok(paused)
    }

    pub(super) fn resume_exception_regions(&mut self, paused: &[usize]) -> Result<(), Error> {
        if paused.is_empty() {
            return Ok(());
        }
        let start = self.new_label();
        self.mark_label(start)?;
        for index in paused {
            self.active_exception_regions[*index].start = Some(start);
        }
        Ok(())
    }

    pub(super) fn push_exception_segment(
        &mut self,
        start: usize,
        end: usize,
        target: usize,
    ) -> Result<(), Error> {
        let start_position = self
            .labels
            .get(start)
            .and_then(|position| *position)
            .ok_or_else(|| Error::Bytecode("exception segment has no start".into()))?;
        let end_position = self
            .labels
            .get(end)
            .and_then(|position| *position)
            .ok_or_else(|| Error::Bytecode("exception segment has no end".into()))?;
        if start_position < end_position {
            self.exception_handlers
                .push(PendingExceptionHandler { start, end, target });
        }
        Ok(())
    }

    pub(super) fn compile_cleanups_to_depth(&mut self, depth: usize) -> Result<(), Error> {
        if depth > self.cleanup_stack.len() {
            return Err(Error::Bytecode("invalid cleanup depth".into()));
        }
        let contexts = self.cleanup_stack.clone();
        for index in (depth..contexts.len()).rev() {
            self.compile_cleanup_context(&contexts[index], index)?;
        }
        self.cleanup_stack = contexts;
        Ok(())
    }

    pub(super) fn compile_cleanup_context(
        &mut self,
        context: &CleanupContext,
        outer_cleanup_depth: usize,
    ) -> Result<(), Error> {
        match context {
            CleanupContext::Finally(context) => {
                self.compile_finally_context(context, outer_cleanup_depth)
            }
            CleanupContext::Iterator(context) => {
                let paused = self.pause_exception_regions(context.exception_depth)?;
                self.emit(
                    "IteratorClose",
                    vec![reg(context.iterator), DecodedOperand::U8(0)],
                );
                self.resume_exception_regions(&paused)
            }
        }
    }

    pub(super) fn compile_finally_context(
        &mut self,
        context: &FinallyContext,
        outer_cleanup_depth: usize,
    ) -> Result<(), Error> {
        let paused = self.pause_exception_regions(context.exception_depth)?;
        let saved_scope = self.scope.clone();
        let saved_environment = self.environment_register;
        let saved_cleanups = self.cleanup_stack.clone();
        self.scope = context.scope.clone();
        self.environment_register = Some(context.environment_register);
        self.cleanup_stack.truncate(outer_cleanup_depth);
        let result = self.compile_block(&context.block);
        self.scope = saved_scope;
        self.environment_register = saved_environment;
        self.cleanup_stack = saved_cleanups;
        result?;
        self.resume_exception_regions(&paused)
    }

    pub(super) fn sorted_current_bindings(&self) -> Result<Vec<Binding>, Error> {
        let mut bindings = self
            .current_scope_bindings()?
            .values()
            .copied()
            .collect::<Vec<_>>();
        bindings.sort_by_key(|binding| binding.slot);
        Ok(bindings)
    }

    pub(super) fn clone_iteration_environment(
        &mut self,
        parent_environment: u8,
        iteration_environment: u8,
        bindings: &[Binding],
    ) -> Result<(), Error> {
        let next_environment = self.alloc_register()?;
        self.emit(
            "CreateInnerEnvironment",
            vec![
                reg(next_environment),
                reg(parent_environment),
                DecodedOperand::U32(bindings.len() as u32),
            ],
        );
        for binding in bindings {
            let value = self.alloc_register()?;
            self.emit(
                "LoadFromEnvironment",
                vec![
                    reg(value),
                    reg(iteration_environment),
                    DecodedOperand::U8(binding.slot),
                ],
            );
            self.emit(
                "StoreToEnvironment",
                vec![
                    reg(next_environment),
                    DecodedOperand::U8(binding.slot),
                    reg(value),
                ],
            );
            self.release_register(value)?;
        }
        self.emit(
            "Mov",
            vec![reg(iteration_environment), reg(next_environment)],
        );
        self.release_register(next_environment)
    }

    pub(super) fn reset_iteration_environment(
        &mut self,
        parent_environment: u8,
        iteration_environment: u8,
        bindings: &[Binding],
    ) -> Result<(), Error> {
        let next_environment = self.alloc_register()?;
        self.emit(
            "CreateInnerEnvironment",
            vec![
                reg(next_environment),
                reg(parent_environment),
                DecodedOperand::U32(bindings.len() as u32),
            ],
        );
        for binding in bindings {
            let empty = self.alloc_register()?;
            self.emit("LoadConstEmpty", vec![reg(empty)]);
            self.emit(
                "StoreToEnvironment",
                vec![
                    reg(next_environment),
                    DecodedOperand::U8(binding.slot),
                    reg(empty),
                ],
            );
            self.release_register(empty)?;
        }
        self.emit(
            "Mov",
            vec![reg(iteration_environment), reg(next_environment)],
        );
        self.release_register(next_environment)
    }

    pub(super) fn compile_var_declaration(&mut self, declaration: &VarDecl) -> Result<(), Error> {
        for declarator in &declaration.decls {
            if let Some(initializer) = &declarator.init {
                let value = self.compile_expression(initializer)?;
                self.compile_pattern_initialization(&declarator.name, value)?;
                self.release_register(value)?;
            } else if declaration.kind == VarDeclKind::Let {
                let value = self.alloc_register()?;
                self.emit("LoadConstUndefined", vec![reg(value)]);
                self.compile_pattern_initialization(&declarator.name, value)?;
                self.release_register(value)?;
            }
        }
        Ok(())
    }

    pub(super) fn compile_pattern_initialization(
        &mut self,
        pattern: &Pat,
        value: u8,
    ) -> Result<(), Error> {
        match pattern {
            Pat::Ident(identifier) => {
                self.emit_binding_initialization(identifier.id.sym.as_ref(), value)
            }
            Pat::Assign(assignment) => {
                let use_default = self.new_label();
                let initialize = self.new_label();
                self.emit_branch("JmpUndefinedLong", use_default, Some(value));
                self.emit_branch("JmpLong", initialize, None);
                self.mark_label(use_default)?;
                let default = self.compile_expression(&assignment.right)?;
                self.emit("Mov", vec![reg(value), reg(default)]);
                self.release_register(default)?;
                self.mark_label(initialize)?;
                self.compile_pattern_initialization(&assignment.left, value)
            }
            Pat::Array(array) => self.compile_array_pattern(array, value),
            Pat::Object(object) => self.compile_object_pattern(object, value),
            Pat::Rest(rest) => self.compile_pattern_initialization(&rest.arg, value),
            Pat::Expr(_) | Pat::Invalid(_) => Err(Error::Unsupported(
                "this binding pattern is not supported by native compilation".into(),
            )),
        }
    }

    pub(super) fn compile_array_pattern(
        &mut self,
        pattern: &swc_core::ecma::ast::ArrayPat,
        value: u8,
    ) -> Result<(), Error> {
        let array = self.emit_array_from(value)?;
        for (index, element) in pattern.elems.iter().enumerate() {
            let Some(element) = element else {
                continue;
            };
            if let Pat::Rest(rest) = element {
                let tail = self.emit_array_slice(array, index)?;
                self.compile_pattern_initialization(&rest.arg, tail)?;
                self.release_register(tail)?;
                continue;
            }
            let item = self.alloc_register()?;
            self.emit_number(item, index as f64);
            self.emit("GetByVal", vec![reg(item), reg(array), reg(item)]);
            self.compile_pattern_initialization(element, item)?;
            self.release_register(item)?;
        }
        self.release_register(array)
    }

    pub(super) fn emit_array_from(&mut self, value: u8) -> Result<u8, Error> {
        self.max_call_arguments = self.max_call_arguments.max(2);
        let constructor = self.alloc_register()?;
        self.emit("GetGlobalObject", vec![reg(constructor)]);
        self.emit_get_by_id(constructor, constructor, "Array", true)?;
        let method = self.alloc_register()?;
        self.emit_get_by_id(method, constructor, "from", false)?;
        let output = self.alloc_register()?;
        self.emit(
            "Call2",
            vec![reg(output), reg(method), reg(constructor), reg(value)],
        );
        self.emit("Mov", vec![reg(constructor), reg(output)]);
        self.release_register(output)?;
        self.release_register(method)?;
        Ok(constructor)
    }

    pub(super) fn emit_array_slice(&mut self, array: u8, start_index: usize) -> Result<u8, Error> {
        self.max_call_arguments = self.max_call_arguments.max(2);
        let method = self.alloc_register()?;
        self.emit_get_by_id(method, array, "slice", false)?;
        let start = self.alloc_register()?;
        self.emit_number(start, start_index as f64);
        let output = self.alloc_register()?;
        self.emit(
            "Call2",
            vec![reg(output), reg(method), reg(array), reg(start)],
        );
        self.emit("Mov", vec![reg(method), reg(output)]);
        self.release_register(output)?;
        self.release_register(start)?;
        Ok(method)
    }

    pub(super) fn compile_object_pattern(
        &mut self,
        pattern: &swc_core::ecma::ast::ObjectPat,
        value: u8,
    ) -> Result<(), Error> {
        self.emit_require_object_coercible(value)?;

        let has_rest = pattern
            .props
            .iter()
            .any(|property| matches!(property, ObjectPatProp::Rest(_)));
        let excluded = if has_rest {
            let object = self.alloc_register()?;
            self.emit("NewObject", vec![reg(object)]);
            Some(object)
        } else {
            None
        };

        for property in &pattern.props {
            match property {
                ObjectPatProp::KeyValue(property) => {
                    let key = self.compile_property_name(&property.key)?;
                    if let Some(excluded) = excluded {
                        self.emit_excluded_property(excluded, key)?;
                    }
                    self.emit("GetByVal", vec![reg(key), reg(value), reg(key)]);
                    self.compile_pattern_initialization(&property.value, key)?;
                    self.release_register(key)?;
                }
                ObjectPatProp::Assign(property) => {
                    let key = self.compile_string_value(property.key.sym.as_ref())?;
                    if let Some(excluded) = excluded {
                        self.emit_excluded_property(excluded, key)?;
                    }
                    self.emit("GetByVal", vec![reg(key), reg(value), reg(key)]);
                    if let Some(default) = &property.value {
                        let use_default = self.new_label();
                        let initialize = self.new_label();
                        self.emit_branch("JmpUndefinedLong", use_default, Some(key));
                        self.emit_branch("JmpLong", initialize, None);
                        self.mark_label(use_default)?;
                        let default = self.compile_expression(default)?;
                        self.emit("Mov", vec![reg(key), reg(default)]);
                        self.release_register(default)?;
                        self.mark_label(initialize)?;
                    }
                    self.emit_binding_initialization(property.key.sym.as_ref(), key)?;
                    self.release_register(key)?;
                }
                ObjectPatProp::Rest(rest) => {
                    let target = self.alloc_register()?;
                    self.emit("NewObject", vec![reg(target)]);
                    let excluded = excluded.expect("object rest allocated an exclusion object");
                    let rest_value =
                        self.emit_builtin_call("copyDataProperties", &[target, value, excluded])?;
                    self.compile_pattern_initialization(&rest.arg, rest_value)?;
                    self.release_register(rest_value)?;
                    self.release_register(target)?;
                }
            }
        }
        if let Some(excluded) = excluded {
            self.release_register(excluded)?;
        }
        Ok(())
    }
}

fn unsupported_statement(statement: &Stmt) -> Error {
    Error::Unsupported(format!(
        "{} statements are not supported by native compilation yet",
        match statement {
            Stmt::With(_) => "with",
            Stmt::Return(_) => "return",
            Stmt::Labeled(_) => "labeled",
            Stmt::Break(_) => "invalid break",
            Stmt::Continue(_) => "invalid continue",
            Stmt::If(_) => "invalid if",
            Stmt::Switch(_) => "switch",
            Stmt::Throw(_) => "throw",
            Stmt::Try(_) => "try",
            Stmt::While(_) => "invalid while",
            Stmt::DoWhile(_) => "invalid do-while",
            Stmt::For(_) => "invalid for",
            Stmt::ForIn(_) => "for-in",
            Stmt::ForOf(_) => "for-of",
            Stmt::Decl(_) => "this declaration",
            _ => "this",
        }
    ))
}
