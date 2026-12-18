use std::{
    collections::{HashMap, HashSet, VecDeque},
    rc::Rc,
};

use crate::binary::{
    DecodedInstruction, DecodedOperand, ExceptionHandlerEntry, HbcString, MinimalFunction,
    MinimalModule, ShapeTableEntry, StringKind, build_minimal_module, encode_instruction,
    write_string_switch_cases,
};
use crate::decompiled_dispatcher::{
    DecompiledDispatcher, DecompiledDispatcherTerminator, parse_decompiled_dispatcher,
};
use crate::spec::BytecodeSpec;
use crate::{literal::LiteralValue, regex as mercury_regex, spec_builtin as mercury_spec_builtin};
use swc_core::atoms::Wtf8Atom;
use swc_core::ecma::ast::{
    ArrowExpr, ArrowFunctionBody, AssignOp, AssignTarget, BinaryOp, BlockStmt, Callee, Decl, Expr,
    ForHead, Function, FunctionBody, Ident, Lit, MemberExpr, MemberProp, MetaPropKind,
    ObjectPatProp, Pat, Program, Prop, PropName, PropOrSpread, Script, SimpleAssignTarget, Stmt,
    TaggedTpl, Tpl, TplElement, UnaryOp, UpdateOp, VarDecl, VarDeclKind, VarDeclOrExpr,
};
use swc_core::ecma::visit::{Visit, VisitWith};

use crate::{Error, SwcModule};

mod backend;
mod expressions;
mod functions;
mod statements;

const LEXICAL_THIS_BINDING: &str = "\0mercury_lexical_this";
const LEXICAL_ARGUMENTS_BINDING: &str = "\0mercury_lexical_arguments";
// Leave 64 registers for the environment and expression temporaries.
const MAX_REGISTER_BINDINGS_PER_SCOPE: usize = 192;
const REGISTER_PRESSURE: &str = "expression needs more than 256 live registers";
const CALLER_EXTRA_REGISTERS_HBC96: u16 = 6;
// HBC 98 adds SHLocals to the caller's stack-frame metadata.
const CALLER_EXTRA_REGISTERS_HBC98: u16 = 7;

/// A native compiler from SWC syntax trees to Hermes bytecode.
///
/// This compiler does not invoke `hermesc`, require a Hermes installation, or
/// execute the input program. It targets HBC 96 and HBC 98 scripts and lowers
/// TypeScript on an internal copy before compilation.
#[derive(Debug, Clone, Copy)]
pub struct HbcCompiler {
    target_version: u32,
}

impl HbcCompiler {
    /// Creates a compiler for `target_version`.
    ///
    /// Versions 96 and 98 are supported. Other versions return
    /// [`Error::Unsupported`] when [`compile`](Self::compile) is called.
    pub fn new(target_version: u32) -> Self {
        Self { target_version }
    }

    /// Compiles a JavaScript or TypeScript module into a complete HBC file.
    ///
    /// The returned bytes can be written directly to an `.hbc` file. Compilation
    /// does not modify `module`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for an unsupported target, an unbundled ES
    /// module, or source syntax outside the native compiler's implemented subset.
    /// Returns [`Error::Bytecode`] if internal encoding or container invariants fail.
    pub fn compile(&self, module: &SwcModule) -> Result<Vec<u8>, Error> {
        if !matches!(self.target_version, 96 | 98) {
            return Err(Error::Unsupported(
                "native compilation currently targets HBC 96 and HBC 98".into(),
            ));
        }
        let program = module.javascript_program();
        let Program::Script(script) = program else {
            return Err(Error::Unsupported(
                "ES modules must be bundled into a script before native compilation".into(),
            ));
        };
        Compiler::new(self.target_version).compile_script(&script)
    }
}

struct Compiler {
    version: u32,
    /// Builtin method name → CallBuiltin index, from the embedded spec.
    builtin_ids: HashMap<String, u32>,
    instructions: Vec<DecodedInstruction>,
    strings: Vec<HbcString>,
    string_kinds: Vec<StringKind>,
    string_ids: HashMap<HbcString, u32>,
    literal_value_buffer: Vec<u8>,
    object_key_buffer: Vec<u8>,
    object_shape_table: Vec<ShapeTableEntry>,
    reg_exps: Vec<mercury_regex::CompiledRegex>,
    reg_exp_ids: HashMap<(String, String), u32>,
    template_object_ids: HashMap<Vec<String>, u32>,
    next_register: u16,
    frame_size: u16,
    max_call_arguments: u16,
    next_cache: u16,
    labels: Vec<Option<usize>>,
    branches: Vec<PendingBranch>,
    frame_moves: Vec<PendingFrameMove>,
    exception_handlers: Vec<PendingExceptionHandler>,
    active_exception_regions: Vec<ActiveExceptionRegion>,
    cleanup_stack: Vec<CleanupContext>,
    break_targets: Vec<ControlTarget>,
    continue_targets: Vec<ControlTarget>,
    pending_functions: VecDeque<PendingFunction>,
    next_function_id: u32,
    scope: Option<Rc<FunctionScope>>,
    environment_register: Option<u8>,
    parent_environment_register: Option<u8>,
    base_registers: u16,
    register_binding_budget: usize,
    is_global: bool,
    current_function_id: u32,
    current_function_kind: NativeFunctionKind,
    current_function_strict: bool,
    current_function_resumable: bool,
    captured_names: HashSet<String>,
    redirect_definition_on_store: bool,
    /// Set while recompiling a function that ran out of registers: every
    /// binding then lives in an environment slot, as before register storage.
    register_bindings_disabled: bool,
    /// File-wide count of `StringSwitchImm` instructions emitted so far.
    string_switch_count: u32,
    /// String-switch tables emitted by the current function.
    pending_string_switches: Vec<PendingStringSwitchTable>,
    /// Aligned, serialized string-switch case tables appended after the
    /// function's opcode bytes.
    string_switch_bytes: Vec<u8>,
}

enum BufferedLiteral {
    Null,
    Undefined,
    Bool(bool),
    Number(f64),
    String(HbcString),
}

#[derive(Clone)]
struct PendingFunction {
    id: u32,
    name: String,
    params: Vec<Pat>,
    body: PendingFunctionBody,
    kind: NativeFunctionKind,
    strict: bool,
    parent_scope: Option<Rc<FunctionScope>>,
}

#[derive(Clone)]
enum PendingFunctionBody {
    Block(FunctionBody),
    Expression(Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeFunctionKind {
    Regular,
    Arrow,
}

impl NativeFunctionKind {
    fn prohibit_invoke(self) -> u8 {
        match self {
            Self::Regular => 2,
            Self::Arrow => 1,
        }
    }
}

#[derive(Debug)]
struct FunctionScope {
    bindings: HashMap<String, Binding>,
    parent: Option<Rc<FunctionScope>>,
    function_id: u32,
    environment_register: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindingKind {
    Var,
    Parameter,
    Let,
    Const,
}

impl BindingKind {
    fn has_tdz(self) -> bool {
        matches!(self, Self::Parameter | Self::Let | Self::Const)
    }
}

#[derive(Clone, Copy, Debug)]
struct Binding {
    slot: u8,
    register: Option<u8>,
    kind: BindingKind,
}

#[derive(Clone, Copy)]
enum BindingLocation {
    Local { environment: u8, binding: Binding },
    Parent { level: u8, binding: Binding },
    Global,
}

/// Registers a function's syntax needs beyond its bindings, measured before
/// deciding how many bindings to keep in registers.
struct SyntaxRegisterReserve {
    call_arguments: usize,
    /// Environment registers of nested lexical scopes and of the body scope
    /// chain when parameters have their own scope.
    scope_registers: usize,
}

struct FunctionStart {
    function_id: u32,
    bindings: Vec<(String, BindingKind)>,
    parent_scope: Option<Rc<FunctionScope>>,
    is_global: bool,
    kind: NativeFunctionKind,
    strict: bool,
    reserve: SyntaxRegisterReserve,
}

#[derive(Default)]
struct CallArityFinder {
    max_arguments: usize,
    scope_depth: usize,
    /// Deepest nesting of statements that may enter a lexical scope, each of
    /// which holds an environment register while its body runs.
    max_scope_depth: usize,
}

impl CallArityFinder {
    fn nested_scope(&mut self, registers: usize, visit: impl FnOnce(&mut Self)) {
        self.scope_depth += registers;
        self.max_scope_depth = self.max_scope_depth.max(self.scope_depth);
        visit(self);
        self.scope_depth -= registers;
    }
}

impl Visit for CallArityFinder {
    fn visit_function(&mut self, _function: &Function) {}

    fn visit_block_stmt(&mut self, block: &BlockStmt) {
        self.nested_scope(1, |finder| block.visit_children_with(finder));
    }

    fn visit_switch_stmt(&mut self, statement: &swc_core::ecma::ast::SwitchStmt) {
        self.nested_scope(1, |finder| statement.visit_children_with(finder));
    }

    fn visit_catch_clause(&mut self, clause: &swc_core::ecma::ast::CatchClause) {
        self.nested_scope(1, |finder| clause.visit_children_with(finder));
    }

    // A loop's per-iteration environment needs a second register.
    fn visit_for_stmt(&mut self, statement: &swc_core::ecma::ast::ForStmt) {
        self.nested_scope(2, |finder| statement.visit_children_with(finder));
    }

    fn visit_for_in_stmt(&mut self, statement: &swc_core::ecma::ast::ForInStmt) {
        self.nested_scope(2, |finder| statement.visit_children_with(finder));
    }

    fn visit_for_of_stmt(&mut self, statement: &swc_core::ecma::ast::ForOfStmt) {
        self.nested_scope(2, |finder| statement.visit_children_with(finder));
    }

    fn visit_arrow_expr(&mut self, _arrow: &ArrowExpr) {}

    fn visit_call_expr(&mut self, call: &swc_core::ecma::ast::CallExpr) {
        self.max_arguments = self.max_arguments.max(call.args.len() + 1);
        call.visit_children_with(self);
    }

    fn visit_new_expr(&mut self, expression: &swc_core::ecma::ast::NewExpr) {
        self.max_arguments = self
            .max_arguments
            .max(expression.args.as_deref().unwrap_or_default().len() + 1);
        expression.visit_children_with(self);
    }

    fn visit_tagged_tpl(&mut self, tagged: &TaggedTpl) {
        // getTemplateObject receives an id, a duplicate flag, and every raw
        // string, plus the implicit receiver counted by CallBuiltin.
        self.max_arguments = self.max_arguments.max(tagged.tpl.quasis.len() + 3);
        tagged.visit_children_with(self);
    }
}

#[derive(Default)]
struct NestedFunctionReferenceFinder {
    function_depth: usize,
    nested_scopes: Vec<HashSet<String>>,
    names: HashSet<String>,
    all_names: HashSet<String>,
}

impl NestedFunctionReferenceFinder {
    fn visit_nested_function<'a>(
        &mut self,
        params: impl IntoIterator<Item = &'a Pat>,
        body: Option<&FunctionBody>,
        regular: bool,
        visit: impl FnOnce(&mut Self),
    ) {
        let mut bindings = Vec::new();
        for parameter in params {
            let _ = collect_pattern_bindings(parameter, BindingKind::Var, &mut bindings);
        }
        if let Some(body) = body {
            let mut names = Vec::new();
            let _ = collect_var_declarations(&body.stmts, &mut names);
            for name in names {
                let _ = add_binding(&mut bindings, name, BindingKind::Var);
            }
            for declaration in top_level_function_declarations(&body.stmts) {
                let _ = add_binding(
                    &mut bindings,
                    declaration.ident.sym.to_string(),
                    BindingKind::Var,
                );
            }
            if let Ok(lexical) = direct_lexical_bindings(&body.stmts) {
                for (name, kind) in lexical {
                    let _ = add_binding(&mut bindings, name, kind);
                }
            }
        }
        if regular {
            let _ = add_binding(&mut bindings, "arguments".into(), BindingKind::Var);
        }
        self.nested_scopes
            .push(bindings.into_iter().map(|(name, _)| name).collect());
        self.function_depth += 1;
        visit(self);
        self.function_depth -= 1;
        self.nested_scopes.pop();
    }
}

impl Visit for NestedFunctionReferenceFinder {
    fn visit_function(&mut self, function: &Function) {
        self.visit_nested_function(
            function.params.iter().map(|parameter| &parameter.pat),
            function.body.as_ref(),
            true,
            |finder| function.visit_children_with(finder),
        );
    }

    fn visit_arrow_expr(&mut self, arrow: &ArrowExpr) {
        let body = match &*arrow.body {
            ArrowFunctionBody::FunctionBody(body) => Some(body),
            ArrowFunctionBody::Expr(_) => None,
        };
        self.visit_nested_function(&arrow.params, body, false, |finder| {
            arrow.visit_children_with(finder);
        });
    }

    fn visit_ident(&mut self, identifier: &Ident) {
        let name = identifier.sym.to_string();
        if self
            .nested_scopes
            .iter()
            .rev()
            .any(|scope| scope.contains(&name))
        {
            return;
        }
        if name == "arguments" {
            self.all_names.insert(name.clone());
        }
        if self.function_depth > 0 {
            self.names.insert(name);
        }
    }
}

#[derive(Clone, Copy)]
struct PendingBranch {
    instruction: usize,
    target: usize,
}

/// One `StringSwitchImm` whose case table and default target resolve once
/// every instruction offset is final.
struct PendingStringSwitchTable {
    default_label: usize,
    /// `(string_id, target label)` in table order.
    cases: Vec<(u32, usize)>,
}

#[derive(Clone, Copy)]
struct PendingFrameMove {
    instruction: usize,
    slot: u16,
}

#[derive(Clone, Copy)]
struct PendingExceptionHandler {
    start: usize,
    end: usize,
    target: usize,
}

#[derive(Clone, Copy)]
struct ActiveExceptionRegion {
    start: Option<usize>,
    target: usize,
}

#[derive(Clone)]
struct FinallyContext {
    block: BlockStmt,
    exception_depth: usize,
    scope: Option<Rc<FunctionScope>>,
    environment_register: u8,
}

#[derive(Clone)]
struct IteratorCleanupContext {
    iterator: u8,
    exception_depth: usize,
}

#[derive(Clone)]
enum CleanupContext {
    Finally(FinallyContext),
    Iterator(IteratorCleanupContext),
}

#[derive(Clone, Copy)]
struct ControlTarget {
    label: usize,
    cleanup_depth: usize,
}

impl Compiler {
    fn new(version: u32) -> Self {
        let builtin_ids = mercury_spec_builtin::load_spec(version)
            .map(|spec| {
                spec.bytecode
                    .builtins
                    .iter()
                    .map(|builtin| (builtin.name.clone(), builtin.index))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            version,
            builtin_ids,
            instructions: Vec::new(),
            strings: Vec::new(),
            string_kinds: Vec::new(),
            string_ids: HashMap::new(),
            literal_value_buffer: Vec::new(),
            object_key_buffer: Vec::new(),
            object_shape_table: Vec::new(),
            reg_exps: Vec::new(),
            reg_exp_ids: HashMap::new(),
            template_object_ids: HashMap::new(),
            next_register: 0,
            frame_size: 0,
            max_call_arguments: 0,
            next_cache: 0,
            labels: Vec::new(),
            branches: Vec::new(),
            frame_moves: Vec::new(),
            exception_handlers: Vec::new(),
            active_exception_regions: Vec::new(),
            cleanup_stack: Vec::new(),
            break_targets: Vec::new(),
            continue_targets: Vec::new(),
            pending_functions: VecDeque::new(),
            next_function_id: 1,
            scope: None,
            environment_register: None,
            parent_environment_register: None,
            base_registers: 0,
            register_binding_budget: MAX_REGISTER_BINDINGS_PER_SCOPE,
            is_global: true,
            current_function_id: 0,
            current_function_kind: NativeFunctionKind::Regular,
            current_function_strict: false,
            current_function_resumable: false,
            captured_names: HashSet::new(),
            redirect_definition_on_store: false,
            register_bindings_disabled: false,
            string_switch_count: 0,
            pending_string_switches: Vec::new(),
            string_switch_bytes: Vec::new(),
        }
    }

    fn compile_script(mut self, script: &Script) -> Result<Vec<u8>, Error> {
        let spec = mercury_spec_builtin::load_spec(self.version)
            .ok_or_else(|| Error::Bytecode("missing embedded HBC 96 spec".into()))?;
        let (directive_count, strict) = directive_prologue(&script.body);
        let mut lexical_bindings = direct_lexical_bindings(&script.body)?;
        let lexical_names = lexical_bindings
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        let captures_this = statements_contain_arrow(&script.body);
        let mut references = NestedFunctionReferenceFinder::default();
        script.body.visit_with(&mut references);
        self.captured_names = references.names;
        if captures_this {
            self.captured_names.insert(LEXICAL_THIS_BINDING.into());
            add_binding(
                &mut lexical_bindings,
                LEXICAL_THIS_BINDING.into(),
                BindingKind::Var,
            )?;
        }
        let mut call_arity = CallArityFinder::default();
        script.body.visit_with(&mut call_arity);
        let global_environment_size = self.begin_function(FunctionStart {
            function_id: 0,
            bindings: lexical_bindings,
            parent_scope: None,
            is_global: true,
            kind: NativeFunctionKind::Regular,
            strict,
            reserve: SyntaxRegisterReserve {
                call_arguments: call_arity.max_arguments,
                scope_registers: call_arity.max_scope_depth,
            },
        })?;
        if captures_this {
            self.initialize_lexical_this()?;
        }
        if self.version == 96 {
            for name in lexical_names {
                let id = self.intern_identifier(&name)?;
                self.emit(
                    "ThrowIfHasRestrictedGlobalProperty",
                    vec![DecodedOperand::U32(id)],
                );
            }
        }

        let mut declarations = Vec::new();
        collect_var_declarations(&script.body, &mut declarations)?;
        declarations.extend(
            top_level_function_declarations(&script.body)
                .map(|declaration| declaration.ident.sym.to_string()),
        );
        let mut declared = HashSet::new();
        declarations.retain(|name| declared.insert(name.clone()));
        for name in declarations {
            let id = self.intern_identifier(&name)?;
            self.emit("DeclareGlobalVar", vec![DecodedOperand::U32(id)]);
        }

        self.hoist_function_declarations(&script.body)?;

        for statement in &script.body[directive_count..] {
            if !matches!(statement, Stmt::Decl(Decl::Fn(_))) {
                self.compile_statement(statement)?;
            }
            debug_assert_eq!(self.next_register, self.base_registers);
        }

        self.emit_implicit_return()?;
        let global =
            self.finish_function("global".into(), 1, global_environment_size, &spec.bytecode)?;
        let mut functions = vec![global];

        while let Some(pending) = self.pending_functions.pop_front() {
            if pending.id as usize != functions.len() {
                return Err(Error::Bytecode(
                    "native compiler assigned a non-contiguous function id".into(),
                ));
            }
            let function = self.compile_pending_function_with_fallback(pending, &spec.bytecode)?;
            functions.push(function);
        }

        let module = MinimalModule {
            version: self.version,
            global_code_index: 0,
            num_string_switch_imms: self.string_switch_count,
            strings: self.strings,
            string_kinds: self.string_kinds,
            literal_value_buffer: self.literal_value_buffer,
            object_key_buffer: self.object_key_buffer,
            object_value_buffer: Vec::new(),
            object_shape_table: self.object_shape_table,
            reg_exps: self
                .reg_exps
                .into_iter()
                .map(|regex| regex.bytecode)
                .collect(),
            functions,
        };
        build_minimal_module(&module, &spec.bytecode)
            .map_err(|error| Error::Bytecode(error.to_string()))
    }

    fn intern_identifier(&mut self, value: &str) -> Result<u32, Error> {
        let id = self.intern(value.into(), StringKind::Identifier)?;
        self.string_kinds[id as usize] = StringKind::Identifier;
        Ok(id)
    }

    fn intern(&mut self, value: HbcString, kind: StringKind) -> Result<u32, Error> {
        if let Some(id) = self.string_ids.get(&value) {
            return Ok(*id);
        }
        let id = u32::try_from(self.strings.len())
            .map_err(|_| Error::Unsupported("too many strings for HBC 96".into()))?;
        self.strings.push(value.clone());
        self.string_kinds.push(kind);
        self.string_ids.insert(value, id);
        Ok(id)
    }

    fn alloc_register(&mut self) -> Result<u8, Error> {
        // Large function headers support the full eight-bit register range.
        if self.next_register > u16::from(u8::MAX) {
            return Err(Error::Unsupported(REGISTER_PRESSURE.into()));
        }
        let register = self.next_register as u8;
        self.next_register += 1;
        self.frame_size = self.frame_size.max(self.next_register);
        Ok(register)
    }

    fn release_register(&mut self, register: u8) -> Result<(), Error> {
        if self.next_register != u16::from(register) + 1 {
            return Err(Error::Bytecode(
                "native compiler register allocation became unbalanced".into(),
            ));
        }
        self.next_register -= 1;
        Ok(())
    }

    fn alloc_cache(&mut self) -> Result<u8, Error> {
        let property_caching_disabled = if self.version >= 98 { u8::MAX } else { 0 };
        if self.next_cache >= u16::from(u8::MAX) {
            return Ok(property_caching_disabled);
        }
        if self.version >= 98 {
            // HBC 98: slots are 0..=254 and 255 means "no cache".
            let cache = self.next_cache as u8;
            self.next_cache += 1;
            Ok(cache)
        } else {
            // HBC 96 (Hermes 0.12): slots are 1..=255 and 0 means "no cache".
            self.next_cache += 1;
            Ok(self.next_cache as u8)
        }
    }

    fn emit(&mut self, name: &str, operands: Vec<DecodedOperand>) {
        self.instructions.push(DecodedInstruction {
            offset: 0,
            opcode: 0,
            name: name.into(),
            operands,
            size: 0,
        });
    }

    fn new_label(&mut self) -> usize {
        let label = self.labels.len();
        self.labels.push(None);
        label
    }

    fn mark_label(&mut self, label: usize) -> Result<(), Error> {
        let instruction = self.instructions.len();
        let slot = self
            .labels
            .get_mut(label)
            .ok_or_else(|| Error::Bytecode("native compiler referenced an invalid label".into()))?;
        if slot.replace(instruction).is_some() {
            return Err(Error::Bytecode(
                "native compiler defined a label more than once".into(),
            ));
        }
        Ok(())
    }

    fn emit_branch(&mut self, name: &str, target: usize, condition: Option<u8>) {
        let instruction = self.instructions.len();
        let mut operands = vec![DecodedOperand::I32(0)];
        if let Some(condition) = condition {
            operands.push(reg(condition));
        }
        self.emit(name, operands);
        self.branches.push(PendingBranch {
            instruction,
            target,
        });
    }

    fn emit_frame_move(&mut self, source: u8, slot: u16) {
        let instruction = self.instructions.len();
        self.emit("Mov", vec![DecodedOperand::U8(0), reg(source)]);
        self.frame_moves
            .push(PendingFrameMove { instruction, slot });
    }
}

fn collect_var_declarations(statements: &[Stmt], names: &mut Vec<String>) -> Result<(), Error> {
    for statement in statements {
        collect_statement_var_declarations(statement, names)?;
    }
    Ok(())
}

fn top_level_function_declarations(
    statements: &[Stmt],
) -> impl Iterator<Item = &swc_core::ecma::ast::FnDecl> {
    statements.iter().filter_map(|statement| match statement {
        Stmt::Decl(Decl::Fn(declaration)) => Some(declaration),
        _ => None,
    })
}

#[derive(Default)]
struct ArrowFinder {
    found: bool,
}

impl Visit for ArrowFinder {
    fn visit_arrow_expr(&mut self, _arrow: &ArrowExpr) {
        self.found = true;
    }

    fn visit_function(&mut self, _function: &Function) {}
}

fn statements_contain_arrow(statements: &[Stmt]) -> bool {
    let mut finder = ArrowFinder::default();
    statements.visit_with(&mut finder);
    finder.found
}

fn pending_body_contains_arrow(body: &PendingFunctionBody) -> bool {
    let mut finder = ArrowFinder::default();
    match body {
        PendingFunctionBody::Block(block) => block.visit_with(&mut finder),
        PendingFunctionBody::Expression(expression) => expression.visit_with(&mut finder),
    }
    finder.found
}

fn patterns_contain_arrow(patterns: &[Pat]) -> bool {
    let mut finder = ArrowFinder::default();
    patterns.visit_with(&mut finder);
    finder.found
}

fn pattern_binds(pattern: &Pat, expected: &str) -> bool {
    let mut bindings = Vec::new();
    collect_pattern_bindings(pattern, BindingKind::Var, &mut bindings).is_ok()
        && bindings.iter().any(|(name, _)| name == expected)
}

fn direct_lexical_bindings(statements: &[Stmt]) -> Result<Vec<(String, BindingKind)>, Error> {
    let mut bindings = Vec::new();
    for statement in statements {
        let Stmt::Decl(Decl::Var(declaration)) = statement else {
            continue;
        };
        if declaration.kind == VarDeclKind::Var {
            continue;
        }
        for (name, kind) in declaration_bindings(declaration)? {
            add_binding(&mut bindings, name, kind)?;
        }
    }
    Ok(bindings)
}

fn declaration_bindings(declaration: &VarDecl) -> Result<Vec<(String, BindingKind)>, Error> {
    let kind = match declaration.kind {
        VarDeclKind::Var => BindingKind::Var,
        VarDeclKind::Let => BindingKind::Let,
        VarDeclKind::Const => BindingKind::Const,
    };
    let mut bindings = Vec::new();
    for declarator in &declaration.decls {
        collect_pattern_bindings(&declarator.name, kind, &mut bindings)?;
    }
    Ok(bindings)
}

fn collect_pattern_bindings(
    pattern: &Pat,
    kind: BindingKind,
    bindings: &mut Vec<(String, BindingKind)>,
) -> Result<(), Error> {
    match pattern {
        Pat::Ident(identifier) => {
            add_binding(bindings, identifier.id.sym.to_string(), kind)?;
        }
        Pat::Array(array) => {
            for element in array.elems.iter().flatten() {
                collect_pattern_bindings(element, kind, bindings)?;
            }
        }
        Pat::Object(object) => {
            for property in &object.props {
                match property {
                    ObjectPatProp::KeyValue(property) => {
                        collect_pattern_bindings(&property.value, kind, bindings)?;
                    }
                    ObjectPatProp::Assign(property) => {
                        add_binding(bindings, property.key.sym.to_string(), kind)?;
                    }
                    ObjectPatProp::Rest(property) => {
                        collect_pattern_bindings(&property.arg, kind, bindings)?;
                    }
                }
            }
        }
        Pat::Assign(assignment) => {
            collect_pattern_bindings(&assignment.left, kind, bindings)?;
        }
        Pat::Rest(rest) => collect_pattern_bindings(&rest.arg, kind, bindings)?,
        Pat::Expr(_) | Pat::Invalid(_) => {
            return Err(Error::Unsupported(
                "this binding pattern is not supported by native compilation".into(),
            ));
        }
    }
    Ok(())
}

fn add_binding(
    bindings: &mut Vec<(String, BindingKind)>,
    name: String,
    kind: BindingKind,
) -> Result<(), Error> {
    if let Some((_, existing)) = bindings.iter_mut().find(|(existing, _)| existing == &name) {
        if matches!(
            (*existing, kind),
            (BindingKind::Var, BindingKind::Var)
                | (BindingKind::Parameter, BindingKind::Var)
                | (BindingKind::Var, BindingKind::Parameter)
        ) {
            if kind == BindingKind::Parameter {
                *existing = BindingKind::Parameter;
            }
            return Ok(());
        }
        return Err(Error::Unsupported(format!(
            "conflicting lexical declaration for `{name}`"
        )));
    }
    bindings.push((name, kind));
    Ok(())
}

fn collect_statement_var_declarations(
    statement: &Stmt,
    names: &mut Vec<String>,
) -> Result<(), Error> {
    match statement {
        Stmt::Decl(Decl::Var(declaration)) if declaration.kind == VarDeclKind::Var => {
            collect_declaration_names(declaration, names)?;
        }
        Stmt::Block(block) => collect_var_declarations(&block.stmts, names)?,
        Stmt::If(statement) => {
            collect_statement_var_declarations(&statement.cons, names)?;
            if let Some(alternative) = &statement.alt {
                collect_statement_var_declarations(alternative, names)?;
            }
        }
        Stmt::While(statement) => collect_statement_var_declarations(&statement.body, names)?,
        Stmt::DoWhile(statement) => collect_statement_var_declarations(&statement.body, names)?,
        Stmt::For(statement) => {
            if let Some(VarDeclOrExpr::VarDecl(declaration)) = &statement.init
                && declaration.kind == VarDeclKind::Var
            {
                collect_declaration_names(declaration, names)?;
            }
            collect_statement_var_declarations(&statement.body, names)?;
        }
        Stmt::ForIn(statement) => {
            if let ForHead::VarDecl(declaration) = &statement.left
                && declaration.kind == VarDeclKind::Var
            {
                collect_declaration_names(declaration, names)?;
            }
            collect_statement_var_declarations(&statement.body, names)?;
        }
        Stmt::ForOf(statement) => {
            if let ForHead::VarDecl(declaration) = &statement.left
                && declaration.kind == VarDeclKind::Var
            {
                collect_declaration_names(declaration, names)?;
            }
            collect_statement_var_declarations(&statement.body, names)?;
        }
        Stmt::Switch(statement) => {
            for case in &statement.cases {
                collect_var_declarations(&case.cons, names)?;
            }
        }
        Stmt::Try(statement) => {
            collect_var_declarations(&statement.block.stmts, names)?;
            if let Some(handler) = &statement.handler {
                collect_var_declarations(&handler.body.stmts, names)?;
            }
            if let Some(finalizer) = &statement.finalizer {
                collect_var_declarations(&finalizer.stmts, names)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_declaration_names(declaration: &VarDecl, names: &mut Vec<String>) -> Result<(), Error> {
    for declarator in &declaration.decls {
        let mut bindings = Vec::new();
        collect_pattern_bindings(&declarator.name, BindingKind::Var, &mut bindings)?;
        names.extend(bindings.into_iter().map(|(name, _)| name));
    }
    Ok(())
}

fn directive_prologue(statements: &[Stmt]) -> (usize, bool) {
    let mut count = 0;
    let mut strict = false;
    for statement in statements {
        let Stmt::Expr(statement) = statement else {
            break;
        };
        let Expr::Lit(Lit::Str(value)) = &*statement.expr else {
            break;
        };
        count += 1;
        strict |= value.value.as_str() == Some("use strict");
    }
    (count, strict)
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
                | "ReifyArgumentsLoose"
                | "ReifyArgumentsStrict"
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

fn reg(value: u8) -> DecodedOperand {
    DecodedOperand::U8(value)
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

fn buffered_property_name(name: &PropName) -> Option<BufferedLiteral> {
    let key = match name {
        PropName::Ident(identifier) => BufferedLiteral::String(identifier.sym.as_ref().into()),
        PropName::Str(string) => BufferedLiteral::String(match string.value.as_str() {
            Some(value) => HbcString::from(value),
            None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
        }),
        PropName::Num(number) => BufferedLiteral::Number(number.value),
        PropName::Computed(property) => buffered_expression(&property.expr)?,
        PropName::BigInt(_) => return None,
    };
    normalize_buffered_key(key)
}

/// Normalizes a key for the HBC 98 object-literal buffer. Canonical array
/// indices — including index-looking strings such as `"7"` — are buffered as
/// numbers, as Hermes does; anything else stays a string. Returns `None` for
/// keys the buffer cannot represent: non-index numbers (Hermes assumes
/// numeric buffer keys are array indices) and null, boolean, or undefined
/// keys, which the buffer decoder cannot decode.
fn normalize_buffered_key(key: BufferedLiteral) -> Option<BufferedLiteral> {
    match key {
        BufferedLiteral::Number(value) => {
            array_index(value).map(|index| BufferedLiteral::Number(f64::from(index)))
        }
        BufferedLiteral::String(text) => Some(match string_array_index(&text) {
            Some(index) => BufferedLiteral::Number(f64::from(index)),
            None => BufferedLiteral::String(text),
        }),
        BufferedLiteral::Null | BufferedLiteral::Undefined | BufferedLiteral::Bool(_) => None,
    }
}

/// An integer in `[0, 2^32 - 1)`; `-0` counts as `0`.
fn array_index(value: f64) -> Option<u32> {
    if value == 0.0 || (value.fract() == 0.0 && value > 0.0 && value < 4294967295.0) {
        Some(value as u32)
    } else {
        None
    }
}

/// The canonical array index a string names, if any: decimal digits only,
/// no leading zeros, and less than `2^32 - 1`.
fn string_array_index(text: &HbcString) -> Option<u32> {
    let digits: Vec<u8> = match text {
        HbcString::Utf8(text) => text.as_bytes().to_vec(),
        HbcString::Utf16(units) => units
            .iter()
            .map(|unit| u8::try_from(*unit).ok())
            .collect::<Option<_>>()?,
    };
    if digits.is_empty() || !digits.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let index = std::str::from_utf8(&digits).ok()?.parse::<u32>().ok()?;
    if index == u32::MAX {
        return None;
    }
    (index.to_string().len() == digits.len()).then_some(index)
}

/// The identity of a normalized buffer key: index keys compare by index,
/// string keys by UTF-16 code units, so `"7"` and `7` collide as they would
/// at runtime.
#[derive(PartialEq, Eq, Hash)]
enum BufferedKey {
    Index(u32),
    String(Vec<u16>),
}

fn buffered_key(key: &BufferedLiteral) -> BufferedKey {
    match key {
        BufferedLiteral::Number(index) => BufferedKey::Index(*index as u32),
        BufferedLiteral::String(HbcString::Utf8(text)) => {
            BufferedKey::String(text.encode_utf16().collect())
        }
        BufferedLiteral::String(HbcString::Utf16(units)) => BufferedKey::String(units.clone()),
        _ => unreachable!("non-key literal in an object key buffer"),
    }
}

fn buffered_expression(expression: &Expr) -> Option<BufferedLiteral> {
    match expression {
        Expr::Lit(Lit::Null(_)) => Some(BufferedLiteral::Null),
        Expr::Lit(Lit::Bool(value)) => Some(BufferedLiteral::Bool(value.value)),
        Expr::Lit(Lit::Num(value)) => Some(BufferedLiteral::Number(value.value)),
        Expr::Lit(Lit::Str(value)) => Some(BufferedLiteral::String(match value.value.as_str() {
            Some(text) => HbcString::from(text),
            None => HbcString::Utf16(value.value.to_ill_formed_utf16().collect()),
        })),
        Expr::Unary(unary) if unary.op == UnaryOp::Void => {
            matches!(&*unary.arg, Expr::Lit(Lit::Num(value)) if value.value == 0.0)
                .then_some(BufferedLiteral::Undefined)
        }
        Expr::Unary(unary) if unary.op == UnaryOp::Minus => match &*unary.arg {
            Expr::Lit(Lit::Num(value)) => Some(BufferedLiteral::Number(-value.value)),
            _ => None,
        },
        _ => None,
    }
}

fn encode_buffered_literal(buffer: &mut Vec<u8>, value: LiteralValue) {
    match value {
        LiteralValue::Null => buffer.push(0x01),
        LiteralValue::Undefined => buffer.push(0x61),
        LiteralValue::Bool(true) => buffer.push(0x11),
        LiteralValue::Bool(false) => buffer.push(0x21),
        LiteralValue::Number(value) => {
            buffer.push(0x31);
            buffer.extend_from_slice(&value.to_le_bytes());
        }
        LiteralValue::String(id) => {
            if let Ok(id) = u16::try_from(id) {
                buffer.push(0x51);
                buffer.extend_from_slice(&id.to_le_bytes());
            } else {
                buffer.push(0x41);
                buffer.extend_from_slice(&id.to_le_bytes());
            }
        }
    }
}
