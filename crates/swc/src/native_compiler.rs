use std::{
    collections::{HashMap, HashSet, VecDeque},
    rc::Rc,
};

use crate::binary::{
    DecodedInstruction, DecodedOperand, ExceptionHandlerEntry, HbcString, MinimalFunction,
    MinimalModule, ShapeTableEntry, StringKind, build_minimal_module, encode_instruction,
    write_string_switch_cases,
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

struct DecompiledDispatcher<'a> {
    cases: Vec<DecompiledDispatcherCase<'a>>,
}

struct DecompiledDispatcherCase<'a> {
    body: &'a [Stmt],
    terminator: DecompiledDispatcherTerminator<'a>,
}

enum DecompiledDispatcherTerminator<'a> {
    Jump(usize),
    Branch {
        test: &'a Expr,
        negate: bool,
        target: usize,
        fallthrough: usize,
    },
    Terminal,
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

    fn begin_function(&mut self, start: FunctionStart) -> Result<u32, Error> {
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

    fn initialize_lexical_this(&mut self) -> Result<(), Error> {
        let value = self.alloc_register()?;
        self.emit_this_load(value);
        self.emit_binding_initialization(LEXICAL_THIS_BINDING, value)?;
        self.release_register(value)
    }

    fn emit_this_load(&mut self, output: u8) {
        if self.current_function_strict {
            self.emit("LoadParam", vec![reg(output), DecodedOperand::U8(0)]);
        } else {
            self.emit("LoadThisNS", vec![reg(output)]);
        }
    }

    fn initialize_scope_bindings(&mut self) -> Result<(), Error> {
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

    fn current_scope_bindings(&self) -> Result<&HashMap<String, Binding>, Error> {
        self.scope
            .as_ref()
            .map(|scope| &scope.bindings)
            .ok_or_else(|| Error::Bytecode("native compiler has no active lexical scope".into()))
    }

    fn register_storage_names(&self, bindings: &[(String, BindingKind)]) -> HashSet<String> {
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

    fn build_binding_map(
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

    fn hoist_function_declarations(&mut self, statements: &[Stmt]) -> Result<(), Error> {
        for declaration in top_level_function_declarations(statements) {
            let name = declaration.ident.sym.to_string();
            let function_id = self.register_function(name.clone(), &declaration.function)?;
            let closure = self.emit_create_closure(function_id)?;
            self.emit_identifier_store(&name, closure)?;
            self.release_register(closure)?;
        }
        Ok(())
    }

    fn register_function(&mut self, name: String, function: &Function) -> Result<u32, Error> {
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

    fn register_accessor(&mut self, name: String, function: &Function) -> Result<u32, Error> {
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

    fn register_arrow(&mut self, arrow: &ArrowExpr) -> Result<u32, Error> {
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

    fn register_pending_function(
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

    fn emit_create_closure(&mut self, function_id: u32) -> Result<u8, Error> {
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
    fn compile_pending_function_with_fallback(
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

    fn compile_pending_function(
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

    fn enter_function_body_scope(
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

    fn initialize_implicit_arguments(&mut self) -> Result<(), Error> {
        let value = self.alloc_register()?;
        self.emit("LoadConstUndefined", vec![reg(value)]);
        let opcode = self.strict_or_loose_opcode("ReifyArguments");
        self.emit(&opcode, vec![reg(value)]);
        self.emit_binding_initialization(LEXICAL_ARGUMENTS_BINDING, value)?;
        self.release_register(value)
    }

    fn emit_implicit_return(&mut self) -> Result<(), Error> {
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

    fn finish_function(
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

    fn compile_statement(&mut self, statement: &Stmt) -> Result<(), Error> {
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

    fn compile_block(&mut self, block: &BlockStmt) -> Result<(), Error> {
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

    fn enter_lexical_scope(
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

    fn leave_lexical_scope(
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

    fn compile_if(&mut self, statement: &swc_core::ecma::ast::IfStmt) -> Result<(), Error> {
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

    fn compile_while(&mut self, statement: &swc_core::ecma::ast::WhileStmt) -> Result<(), Error> {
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

    fn compile_decompiled_dispatcher(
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

    fn compile_do_while(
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

    fn compile_for(&mut self, statement: &swc_core::ecma::ast::ForStmt) -> Result<(), Error> {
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

    fn compile_for_loop(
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

    fn compile_for_in(&mut self, statement: &swc_core::ecma::ast::ForInStmt) -> Result<(), Error> {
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

    fn compile_for_iteration_head(&mut self, head: &ForHead, value: u8) -> Result<(), Error> {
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

    fn compile_for_of(&mut self, statement: &swc_core::ecma::ast::ForOfStmt) -> Result<(), Error> {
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

    fn compile_assignment_pattern(&mut self, pattern: &Pat, value: u8) -> Result<(), Error> {
        match pattern {
            Pat::Ident(identifier) => self.emit_identifier_store(identifier.id.sym.as_ref(), value),
            Pat::Expr(expression) => self.compile_assignment_target_value(expression, value),
            _ => Err(Error::Unsupported(
                "destructuring iteration assignment targets are not supported by native compilation yet"
                    .into(),
            )),
        }
    }

    fn compile_assignment_target_value(&mut self, target: &Expr, value: u8) -> Result<(), Error> {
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

    fn compile_switch(&mut self, statement: &swc_core::ecma::ast::SwitchStmt) -> Result<(), Error> {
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

    fn compile_try(&mut self, statement: &swc_core::ecma::ast::TryStmt) -> Result<(), Error> {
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

    fn compile_catch_clause(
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

    fn begin_exception_region(&mut self, target: usize) -> Result<(), Error> {
        let start = self.new_label();
        self.mark_label(start)?;
        self.active_exception_regions.push(ActiveExceptionRegion {
            start: Some(start),
            target,
        });
        Ok(())
    }

    fn end_exception_region(&mut self) -> Result<(), Error> {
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

    fn pause_exception_regions(&mut self, depth: usize) -> Result<Vec<usize>, Error> {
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

    fn resume_exception_regions(&mut self, paused: &[usize]) -> Result<(), Error> {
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

    fn push_exception_segment(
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

    fn compile_cleanups_to_depth(&mut self, depth: usize) -> Result<(), Error> {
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

    fn compile_cleanup_context(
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

    fn compile_finally_context(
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

    fn sorted_current_bindings(&self) -> Result<Vec<Binding>, Error> {
        let mut bindings = self
            .current_scope_bindings()?
            .values()
            .copied()
            .collect::<Vec<_>>();
        bindings.sort_by_key(|binding| binding.slot);
        Ok(bindings)
    }

    fn clone_iteration_environment(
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

    fn reset_iteration_environment(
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

    fn compile_var_declaration(&mut self, declaration: &VarDecl) -> Result<(), Error> {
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

    fn compile_pattern_initialization(&mut self, pattern: &Pat, value: u8) -> Result<(), Error> {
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

    fn compile_array_pattern(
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

    fn emit_array_from(&mut self, value: u8) -> Result<u8, Error> {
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

    fn emit_array_slice(&mut self, array: u8, start_index: usize) -> Result<u8, Error> {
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

    fn compile_object_pattern(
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

    fn emit_require_object_coercible(&mut self, value: u8) -> Result<(), Error> {
        let nullish = self.alloc_register()?;
        self.emit("LoadConstNull", vec![reg(nullish)]);
        self.emit("Eq", vec![reg(nullish), reg(nullish), reg(value)]);
        let valid = self.new_label();
        self.emit_branch("JmpFalseLong", valid, Some(nullish));
        let message = self.compile_string_value("Cannot destructure 'undefined' or 'null'.")?;
        let thrown = self.emit_builtin_call("throwTypeError", &[message])?;
        self.release_register(thrown)?;
        self.release_register(message)?;
        self.mark_label(valid)?;
        self.release_register(nullish)
    }

    fn emit_excluded_property(&mut self, excluded: u8, key: u8) -> Result<(), Error> {
        let zero = self.alloc_register()?;
        self.emit("LoadConstZero", vec![reg(zero)]);
        self.emit_define_own(excluded, zero, key);
        self.release_register(zero)
    }

    fn emit_builtin_call(&mut self, name: &'static str, arguments: &[u8]) -> Result<u8, Error> {
        let argument_count = u8::try_from(arguments.len() + 1)
            .map_err(|_| Error::Unsupported("too many builtin arguments".into()))?;
        let builtin = self.builtin_ids.get(name).copied().ok_or_else(|| {
            Error::Unsupported(format!(
                "builtin {name} is unavailable in HBC {}",
                self.version
            ))
        })?;
        let builtin = u8::try_from(builtin).map_err(|_| {
            Error::Unsupported(format!(
                "builtin {name} index does not fit CallBuiltin in HBC {}",
                self.version
            ))
        })?;
        self.max_call_arguments = self.max_call_arguments.max(u16::from(argument_count));
        for (index, argument) in arguments.iter().enumerate() {
            self.emit_frame_move(*argument, (index + 1) as u16);
        }
        let output = self.alloc_register()?;
        self.emit(
            "CallBuiltin",
            vec![
                reg(output),
                DecodedOperand::U8(builtin),
                DecodedOperand::U8(argument_count),
            ],
        );
        Ok(output)
    }

    fn emit_binary_operation(
        &mut self,
        operator: BinaryOp,
        left: u8,
        right: u8,
    ) -> Result<(), Error> {
        if operator == BinaryOp::Exp {
            let output = self.emit_builtin_call("exponentiationOperator", &[left, right])?;
            self.emit("Mov", vec![reg(left), reg(output)]);
            return self.release_register(output);
        }
        let opcode = binary_opcode(operator).ok_or_else(|| {
            Error::Unsupported(format!(
                "binary operator `{operator}` is not supported by native compilation yet"
            ))
        })?;
        let (left_source, right_source) = self.take_binary_operand_moves(left, right);
        self.emit(opcode, vec![reg(left), reg(left_source), reg(right_source)]);
        Ok(())
    }

    fn take_binary_operand_moves(&mut self, left: u8, right: u8) -> (u8, u8) {
        let right_source = self.take_last_move(right).unwrap_or(right);
        let left_source = self
            .take_last_move(left)
            .or_else(|| self.take_move_before_independent_result(left, right))
            .unwrap_or(left);
        (left_source, right_source)
    }

    /// Forward a register copy directly into its consumer. A label or outgoing
    /// frame move at either boundary makes this local rewrite unsafe.
    fn take_last_move(&mut self, destination: u8) -> Option<u8> {
        let index = self.instructions.len().checked_sub(1)?;
        if !self.can_remove_trailing_instructions(index) {
            return None;
        }
        let source = match &self.instructions[index] {
            instruction
                if instruction.name == "Mov"
                    && instruction.operands.first() == Some(&reg(destination))
                    && instruction.operands.len() == 2 =>
            {
                match instruction.operands[1] {
                    DecodedOperand::U8(source) => source,
                    _ => return None,
                }
            }
            _ => return None,
        };
        self.instructions.pop();
        Some(source)
    }

    fn emit_final_value(&mut self, opcode: &str, value: u8) {
        let source = self.take_last_move(value).unwrap_or(value);
        self.emit(opcode, vec![reg(source)]);
    }

    /// Fold the left operand of a binary operation when the right operand is a
    /// single independent definition, such as `local | 0`. The intervening
    /// instruction must not read registers or overwrite the move's source.
    fn take_move_before_independent_result(
        &mut self,
        destination: u8,
        result_register: u8,
    ) -> Option<u8> {
        let index = self.instructions.len().checked_sub(2)?;
        if !self.can_remove_trailing_instructions(index) {
            return None;
        }
        let source = match &self.instructions[index] {
            instruction
                if instruction.name == "Mov"
                    && instruction.operands.first() == Some(&reg(destination))
                    && instruction.operands.len() == 2 =>
            {
                match instruction.operands[1] {
                    DecodedOperand::U8(source) => source,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let result = &self.instructions[index + 1];
        if source == result_register
            || result.operands.first() != Some(&reg(result_register))
            || result.operands[1..]
                .iter()
                .any(|operand| matches!(operand, DecodedOperand::U8(_)))
        {
            return None;
        }
        self.instructions.remove(index);
        Some(source)
    }

    fn can_remove_trailing_instructions(&self, start: usize) -> bool {
        !self.labels.iter().flatten().any(|label| *label >= start)
            && !self
                .frame_moves
                .iter()
                .any(|pending| pending.instruction >= start)
    }

    fn compile_expression(&mut self, expression: &Expr) -> Result<u8, Error> {
        match expression {
            Expr::Lit(literal) => self.compile_literal(literal),
            Expr::Array(array) => self.compile_array(array),
            Expr::Object(object) => self.compile_object(object),
            Expr::This(_) => {
                if self.current_function_kind == NativeFunctionKind::Arrow {
                    return self.compile_identifier(LEXICAL_THIS_BINDING);
                }
                let output = self.alloc_register()?;
                self.emit_this_load(output);
                Ok(output)
            }
            Expr::MetaProp(property) if property.kind == MetaPropKind::NewTarget => {
                let output = self.alloc_register()?;
                self.emit("GetNewTarget", vec![reg(output)]);
                Ok(output)
            }
            Expr::Ident(identifier) => self.compile_identifier(identifier.sym.as_ref()),
            Expr::Paren(expression) => self.compile_expression(&expression.expr),
            Expr::Seq(sequence) => {
                let Some((last, prefix)) = sequence.exprs.split_last() else {
                    return Err(Error::Unsupported("empty sequence expression".into()));
                };
                for expression in prefix {
                    let result = self.compile_expression(expression)?;
                    self.release_register(result)?;
                }
                self.compile_expression(last)
            }
            Expr::Unary(expression) => self.compile_unary(expression.op, &expression.arg),
            Expr::Cond(expression) => {
                self.compile_conditional(&expression.test, &expression.cons, &expression.alt)
            }
            Expr::Bin(expression)
                if matches!(
                    expression.op,
                    BinaryOp::LogicalAnd | BinaryOp::LogicalOr | BinaryOp::NullishCoalescing
                ) =>
            {
                self.compile_short_circuit(expression.op, &expression.left, &expression.right)
            }
            Expr::Bin(expression) => {
                let left = self.compile_expression(&expression.left)?;
                let right = self.compile_expression(&expression.right)?;
                self.emit_binary_operation(expression.op, left, right)?;
                self.release_register(right)?;
                Ok(left)
            }
            Expr::Member(member) => self.compile_member_read(member),
            Expr::Assign(assignment) if assignment.op == AssignOp::Assign => {
                self.compile_assignment(&assignment.left, &assignment.right)
            }
            Expr::Assign(assignment) => {
                self.compile_compound_assignment(assignment.op, &assignment.left, &assignment.right)
            }
            Expr::Update(update) => self.compile_update(update.op, update.prefix, &update.arg),
            Expr::Call(call) => self.compile_call(call),
            Expr::Tpl(template) => self.compile_template(template),
            Expr::TaggedTpl(tagged) => self.compile_tagged_template(tagged),
            Expr::New(expression) => self.compile_new(expression),
            Expr::Fn(function) => {
                let name = function
                    .ident
                    .as_ref()
                    .map(|identifier| identifier.sym.to_string())
                    .unwrap_or_default();
                let function_id = self.register_function(name, &function.function)?;
                self.emit_create_closure(function_id)
            }
            Expr::Arrow(arrow) => {
                let function_id = self.register_arrow(arrow)?;
                self.emit_create_closure(function_id)
            }
            other => Err(unsupported_expression(other)),
        }
    }

    fn compile_array(&mut self, array: &swc_core::ecma::ast::ArrayLit) -> Result<u8, Error> {
        if array
            .elems
            .iter()
            .flatten()
            .any(|element| element.spread.is_some())
        {
            let output = self.alloc_register()?;
            self.emit("NewArray", vec![reg(output), DecodedOperand::U16(0)]);
            let next_index = self.alloc_register()?;
            self.emit("LoadConstZero", vec![reg(next_index)]);
            for element in &array.elems {
                if let Some(element) = element {
                    let value = self.compile_expression(&element.expr)?;
                    if element.spread.is_some() {
                        let updated =
                            self.emit_builtin_call("arraySpread", &[output, value, next_index])?;
                        self.emit("Mov", vec![reg(next_index), reg(updated)]);
                        self.release_register(updated)?;
                    } else {
                        self.emit_define_own(output, value, next_index);
                        self.emit("Inc", vec![reg(next_index), reg(next_index)]);
                    }
                    self.release_register(value)?;
                } else {
                    self.emit("Inc", vec![reg(next_index), reg(next_index)]);
                }
            }
            self.emit_put_by_id(output, next_index, "length")?;
            self.release_register(next_index)?;
            return Ok(output);
        }

        // The dense opcodes index existing elements, so they are only safe
        // while every literal index fits the NewArray size hint (u16).
        let dense = array.elems.len() <= usize::from(u16::MAX);
        let length = u16::try_from(array.elems.len()).unwrap_or(0);
        let output = self.alloc_register()?;
        self.emit("NewArray", vec![reg(output), DecodedOperand::U16(length)]);
        for (index, element) in array.elems.iter().enumerate() {
            let Some(element) = element else {
                continue;
            };
            let value = self.compile_expression(&element.expr)?;
            let value_source = self.take_last_move(value).unwrap_or(value);
            if dense {
                if let Ok(index) = u8::try_from(index) {
                    let opcode = if self.version >= 98 {
                        "DefineOwnInDenseArray"
                    } else {
                        "PutOwnByIndex"
                    };
                    self.emit(
                        opcode,
                        vec![reg(output), reg(value_source), DecodedOperand::U8(index)],
                    );
                } else {
                    let opcode = if self.version >= 98 {
                        "DefineOwnInDenseArrayL"
                    } else {
                        "PutOwnByIndexL"
                    };
                    let index = if self.version >= 98 {
                        DecodedOperand::U16(index as u16)
                    } else {
                        DecodedOperand::U32(index as u32)
                    };
                    self.emit(opcode, vec![reg(output), reg(value_source), index]);
                }
            } else {
                let index = u32::try_from(index)
                    .map_err(|_| Error::Unsupported("array literal index exceeds u32".into()))?;
                let (short, long) = if self.version >= 98 {
                    ("DefineOwnByIndex", "DefineOwnByIndexL")
                } else {
                    ("PutOwnByIndex", "PutOwnByIndexL")
                };
                if let Ok(index) = u8::try_from(index) {
                    self.emit(
                        short,
                        vec![reg(output), reg(value_source), DecodedOperand::U8(index)],
                    );
                } else {
                    self.emit(
                        long,
                        vec![reg(output), reg(value_source), DecodedOperand::U32(index)],
                    );
                }
            }
            self.release_register(value)?;
        }
        if length == 0 && !array.elems.is_empty() {
            let length_register = self.alloc_register()?;
            self.emit_number(length_register, array.elems.len() as f64);
            self.emit_put_by_id(output, length_register, "length")?;
            self.release_register(length_register)?;
        }
        Ok(output)
    }

    fn compile_object(&mut self, object: &swc_core::ecma::ast::ObjectLit) -> Result<u8, Error> {
        if self.version >= 98
            && object.props.len() > usize::from(u16::MAX)
            && let Some(output) = self.compile_buffered_object(object)?
        {
            return Ok(output);
        }
        let output = self.alloc_register()?;
        self.emit("NewObject", vec![reg(output)]);
        for property in &object.props {
            let PropOrSpread::Prop(property) = property else {
                let PropOrSpread::Spread(spread) = property else {
                    unreachable!();
                };
                let source = self.compile_expression(&spread.expr)?;
                let copied = self.emit_builtin_call("copyDataProperties", &[output, source])?;
                self.release_register(copied)?;
                self.release_register(source)?;
                continue;
            };
            match &**property {
                Prop::Shorthand(identifier) => {
                    let key = self.compile_string_value(identifier.sym.as_ref())?;
                    let value = self.compile_identifier(identifier.sym.as_ref())?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::KeyValue(property) => {
                    if is_proto_setter_name(&property.key) {
                        let parent = self.compile_expression(&property.value)?;
                        let updated =
                            self.emit_builtin_call("silentSetPrototypeOf", &[output, parent])?;
                        self.release_register(updated)?;
                        self.release_register(parent)?;
                        continue;
                    }
                    let key = self.compile_property_name(&property.key)?;
                    let value = self.compile_expression(&property.value)?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Method(method) => {
                    let key = self.compile_property_name(&method.key)?;
                    let name = property_function_name(&method.key, "");
                    let function_id = self.register_function(name, &method.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_own(output, value, key);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Getter(getter) => {
                    let key = self.compile_property_name(&getter.key)?;
                    let name = property_function_name(&getter.key, "get ");
                    let function_id = self.register_accessor(name, &getter.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_accessor(output, key, Some(value), None)?;
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Setter(setter) => {
                    let key = self.compile_property_name(&setter.key)?;
                    let name = property_function_name(&setter.key, "set ");
                    let function_id = self.register_accessor(name, &setter.function)?;
                    let value = self.emit_create_closure(function_id)?;
                    self.emit_define_accessor(output, key, None, Some(value))?;
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
                Prop::Assign(_) => {
                    return Err(Error::Unsupported(
                        "assignment properties are not valid in object literals".into(),
                    ));
                }
            }
        }
        Ok(output)
    }

    fn compile_buffered_object(
        &mut self,
        object: &swc_core::ecma::ast::ObjectLit,
    ) -> Result<Option<u8>, Error> {
        let mut keys = Vec::with_capacity(object.props.len());
        let mut values = Vec::with_capacity(object.props.len());
        let mut seen_keys = HashSet::with_capacity(object.props.len());
        for property in &object.props {
            let PropOrSpread::Prop(property) = property else {
                return Ok(None);
            };
            let Prop::KeyValue(property) = &**property else {
                return Ok(None);
            };
            if is_proto_setter_name(&property.key) {
                return Ok(None);
            }
            let Some(key) = buffered_property_name(&property.key) else {
                return Ok(None);
            };
            // Duplicate keys corrupt the hidden class: its property count
            // would exceed the buffered key count.
            if !seen_keys.insert(buffered_key(&key)) {
                return Ok(None);
            }
            let Some(value) = buffered_expression(&property.value) else {
                return Ok(None);
            };
            keys.push(key);
            values.push(value);
        }

        let key_offset = u32::try_from(self.object_key_buffer.len())
            .map_err(|_| Error::Unsupported("object key buffer exceeds HBC 98".into()))?;
        let value_offset = u32::try_from(self.literal_value_buffer.len())
            .map_err(|_| Error::Unsupported("literal value buffer exceeds HBC 98".into()))?;
        let num_props = u32::try_from(keys.len())
            .map_err(|_| Error::Unsupported("too many properties in object shape".into()))?;
        for key in keys {
            let key = self.intern_buffered_literal(key)?;
            if let LiteralValue::String(id) = key {
                self.string_kinds[id as usize] = StringKind::Identifier;
            }
            encode_buffered_literal(&mut self.object_key_buffer, key);
        }
        for value in values {
            let value = self.intern_buffered_literal(value)?;
            encode_buffered_literal(&mut self.literal_value_buffer, value);
        }
        let shape_index = u32::try_from(self.object_shape_table.len())
            .map_err(|_| Error::Unsupported("too many HBC 98 object shapes".into()))?;
        self.object_shape_table.push(ShapeTableEntry {
            key_buffer_offset: key_offset,
            num_props,
        });
        let output = self.alloc_register()?;
        if let (Ok(shape_index), Ok(value_offset)) =
            (u16::try_from(shape_index), u16::try_from(value_offset))
        {
            self.emit(
                "NewObjectWithBuffer",
                vec![
                    reg(output),
                    DecodedOperand::U16(shape_index),
                    DecodedOperand::U16(value_offset),
                ],
            );
        } else {
            self.emit(
                "NewObjectWithBufferLong",
                vec![
                    reg(output),
                    DecodedOperand::U32(shape_index),
                    DecodedOperand::U32(value_offset),
                ],
            );
        }
        Ok(Some(output))
    }

    fn intern_buffered_literal(&mut self, value: BufferedLiteral) -> Result<LiteralValue, Error> {
        Ok(match value {
            BufferedLiteral::Null => LiteralValue::Null,
            BufferedLiteral::Undefined => LiteralValue::Undefined,
            BufferedLiteral::Bool(value) => LiteralValue::Bool(value),
            BufferedLiteral::Number(value) => LiteralValue::Number(value),
            BufferedLiteral::String(value) => {
                LiteralValue::String(self.intern(value, StringKind::String)?)
            }
        })
    }

    fn compile_property_name(&mut self, name: &PropName) -> Result<u8, Error> {
        match name {
            PropName::Ident(identifier) => self.compile_string_value(identifier.sym.as_ref()),
            PropName::Str(string) => {
                let value = match string.value.as_str() {
                    Some(value) => HbcString::from(value),
                    None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
                };
                self.compile_hbc_string_value(value)
            }
            PropName::Num(number) => {
                let output = self.alloc_register()?;
                self.emit_number(output, number.value);
                Ok(output)
            }
            PropName::Computed(property) => self.compile_expression(&property.expr),
            PropName::BigInt(_) => Err(Error::Unsupported(
                "BigInt property names are not supported by native compilation yet".into(),
            )),
        }
    }

    fn compile_string_value(&mut self, value: &str) -> Result<u8, Error> {
        self.compile_hbc_string_value(value.into())
    }

    fn compile_wtf8_string_value(&mut self, value: &Wtf8Atom) -> Result<u8, Error> {
        self.compile_hbc_string_value(match value.as_str() {
            Some(value) => HbcString::from(value),
            None => HbcString::Utf16(value.to_ill_formed_utf16().collect()),
        })
    }

    fn compile_hbc_string_value(&mut self, value: HbcString) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        let id = self.intern(value, StringKind::String)?;
        self.emit_load_string(output, id);
        Ok(output)
    }

    fn emit_define_own(&mut self, object: u8, value: u8, key: u8) {
        let opcode = if self.version >= 98 {
            "DefineOwnByVal"
        } else {
            "PutOwnByVal"
        };
        self.emit(
            opcode,
            vec![reg(object), reg(value), reg(key), DecodedOperand::U8(1)],
        );
    }

    fn emit_define_accessor(
        &mut self,
        object: u8,
        key: u8,
        getter: Option<u8>,
        setter: Option<u8>,
    ) -> Result<(), Error> {
        let missing = self.alloc_register()?;
        self.emit("LoadConstUndefined", vec![reg(missing)]);
        let opcode = if self.version >= 98 {
            "DefineOwnGetterSetterByVal"
        } else {
            "PutOwnGetterSetterByVal"
        };
        self.emit(
            opcode,
            vec![
                reg(object),
                reg(key),
                reg(getter.unwrap_or(missing)),
                reg(setter.unwrap_or(missing)),
                DecodedOperand::U8(1),
            ],
        );
        self.release_register(missing)
    }

    fn compile_conditional(
        &mut self,
        test: &Expr,
        consequent: &Expr,
        alternative: &Expr,
    ) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        let alternative_label = self.new_label();
        let end = self.new_label();
        let test = self.compile_expression(test)?;
        self.emit_branch("JmpFalseLong", alternative_label, Some(test));
        self.release_register(test)?;

        let consequent = self.compile_expression(consequent)?;
        self.emit("Mov", vec![reg(output), reg(consequent)]);
        self.release_register(consequent)?;
        self.emit_branch("JmpLong", end, None);

        self.mark_label(alternative_label)?;
        let alternative = self.compile_expression(alternative)?;
        self.emit("Mov", vec![reg(output), reg(alternative)]);
        self.release_register(alternative)?;
        self.mark_label(end)?;
        Ok(output)
    }

    fn compile_short_circuit(
        &mut self,
        operator: BinaryOp,
        left: &Expr,
        right: &Expr,
    ) -> Result<u8, Error> {
        let output = self.compile_expression(left)?;
        let end = self.new_label();
        match operator {
            BinaryOp::LogicalAnd => self.emit_branch("JmpFalseLong", end, Some(output)),
            BinaryOp::LogicalOr => self.emit_branch("JmpTrueLong", end, Some(output)),
            BinaryOp::NullishCoalescing => {
                let evaluate_right = self.new_label();
                self.emit_branch("JmpUndefinedLong", evaluate_right, Some(output));
                let is_null = self.alloc_register()?;
                self.emit("LoadConstNull", vec![reg(is_null)]);
                self.emit("StrictEq", vec![reg(is_null), reg(output), reg(is_null)]);
                self.emit_branch("JmpFalseLong", end, Some(is_null));
                self.release_register(is_null)?;
                self.mark_label(evaluate_right)?;
            }
            _ => unreachable!(),
        }

        let right = self.compile_expression(right)?;
        self.emit("Mov", vec![reg(output), reg(right)]);
        self.release_register(right)?;
        self.mark_label(end)?;
        Ok(output)
    }

    fn compile_literal(&mut self, literal: &Lit) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        match literal {
            Lit::Null(_) => self.emit("LoadConstNull", vec![reg(output)]),
            Lit::Bool(value) => self.emit(
                if value.value {
                    "LoadConstTrue"
                } else {
                    "LoadConstFalse"
                },
                vec![reg(output)],
            ),
            Lit::Num(number) => self.emit_number(output, number.value),
            Lit::Str(string) => {
                let value = match string.value.as_str() {
                    Some(value) => HbcString::from(value),
                    None => HbcString::Utf16(string.value.to_ill_formed_utf16().collect()),
                };
                let id = self.intern(value, StringKind::String)?;
                self.emit_load_string(output, id);
            }
            Lit::Regex(regex) => {
                let operands = match self.reg_exp_operands(&regex.exp, &regex.flags) {
                    Ok(operands) => operands,
                    Err(error) => {
                        self.release_register(output)?;
                        return Err(error);
                    }
                };
                let mut instruction = operands.map(DecodedOperand::U32).to_vec();
                instruction.insert(0, reg(output));
                self.emit("CreateRegExp", instruction);
                self.emit_regex_group_names(output, operands[2])?;
            }
            _ => {
                self.release_register(output)?;
                return Err(Error::Unsupported(
                    "this literal kind is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(output)
    }

    fn emit_number(&mut self, output: u8, value: f64) {
        if value == 0.0 && value.is_sign_positive() {
            self.emit("LoadConstZero", vec![reg(output)]);
        } else if value.fract() == 0.0 && (0.0..=255.0).contains(&value) {
            self.emit(
                "LoadConstUInt8",
                vec![reg(output), DecodedOperand::U8(value as u8)],
            );
        } else if value.fract() == 0.0 && value >= i32::MIN as f64 && value <= i32::MAX as f64 {
            self.emit(
                "LoadConstInt",
                vec![reg(output), DecodedOperand::I32(value as i32)],
            );
        } else {
            self.emit(
                "LoadConstDouble",
                vec![reg(output), DecodedOperand::F64(value)],
            );
        }
    }

    fn compile_identifier(&mut self, name: &str) -> Result<u8, Error> {
        match self.resolve_binding(name)? {
            BindingLocation::Local {
                environment,
                binding,
            } => {
                let output = self.alloc_register()?;
                if let Some(register) = binding.register {
                    self.emit("Mov", vec![reg(output), reg(register)]);
                } else {
                    self.emit(
                        "LoadFromEnvironment",
                        vec![
                            reg(output),
                            reg(environment),
                            DecodedOperand::U8(binding.slot),
                        ],
                    );
                }
                self.emit_tdz_check(output, binding.kind);
                Ok(output)
            }
            BindingLocation::Parent { level, binding } => {
                let output = self.alloc_register()?;
                let environment = if let Some(environment) = self.cached_parent_environment(level) {
                    environment
                } else {
                    self.emit_get_environment(output, level)?;
                    output
                };
                self.emit(
                    "LoadFromEnvironment",
                    vec![
                        reg(output),
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                    ],
                );
                self.emit_tdz_check(output, binding.kind);
                Ok(output)
            }
            BindingLocation::Global => {
                let output = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(output)]);
                if name != "globalThis" {
                    self.emit_get_by_id(output, output, name, true)?;
                }
                Ok(output)
            }
        }
    }

    fn emit_identifier_store(&mut self, name: &str, value: u8) -> Result<(), Error> {
        let location = self.resolve_binding(name)?;
        match location {
            BindingLocation::Local {
                environment,
                binding,
            } => self.emit_checked_binding_store(name, environment, binding, value)?,
            BindingLocation::Parent { level, binding } => {
                if let Some(environment) = self.cached_parent_environment(level) {
                    self.emit_checked_binding_store(name, environment, binding, value)?;
                } else {
                    let environment = self.alloc_register()?;
                    self.emit_get_environment(environment, level)?;
                    self.emit_checked_binding_store(name, environment, binding, value)?;
                    self.release_register(environment)?;
                }
            }
            BindingLocation::Global => {
                let global = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(global)]);
                self.emit_put_by_id(global, value, name)?;
                self.release_register(global)?;
            }
        }
        Ok(())
    }

    fn emit_checked_binding_store(
        &mut self,
        name: &str,
        environment: u8,
        binding: Binding,
        value: u8,
    ) -> Result<(), Error> {
        if binding.kind.has_tdz() {
            let current = self.alloc_register()?;
            if let Some(register) = binding.register {
                self.emit("Mov", vec![reg(current), reg(register)]);
            } else {
                self.emit(
                    "LoadFromEnvironment",
                    vec![
                        reg(current),
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                    ],
                );
            }
            self.emit_tdz_check(current, binding.kind);
            self.release_register(current)?;
        }
        if binding.kind == BindingKind::Const {
            return self.emit_const_assignment_error(name);
        }
        if let Some(register) = binding.register {
            if !self.redirect_definition_on_store || !self.redirect_last_definition(register, value)
            {
                self.emit("Mov", vec![reg(register), reg(value)]);
            }
        } else {
            self.emit(
                "StoreToEnvironment",
                vec![
                    reg(environment),
                    DecodedOperand::U8(binding.slot),
                    reg(value),
                ],
            );
        }
        Ok(())
    }

    fn redirect_last_definition(&mut self, output: u8, value: u8) -> bool {
        if self
            .labels
            .iter()
            .flatten()
            .any(|label| *label == self.instructions.len())
        {
            return false;
        }
        let Some(instruction) = self.instructions.last_mut() else {
            return false;
        };
        if !defines_first_register(&instruction.name)
            || instruction.operands.first() != Some(&reg(value))
        {
            return false;
        }
        instruction.operands[0] = reg(output);
        true
    }

    fn emit_const_assignment_error(&mut self, name: &str) -> Result<(), Error> {
        self.max_call_arguments = self.max_call_arguments.max(2);
        let constructor = self.alloc_register()?;
        self.emit("GetGlobalObject", vec![reg(constructor)]);
        self.emit_get_by_id(constructor, constructor, "TypeError", true)?;

        let receiver = self.alloc_register()?;
        self.emit_create_this(receiver, constructor)?;
        let message =
            self.compile_string_value(&format!("Assignment to constant variable `{name}`"))?;
        self.emit_frame_move(receiver, 0);
        self.emit_frame_move(message, 1);

        let raw_result = self.alloc_register()?;
        self.emit(
            "Construct",
            vec![reg(raw_result), reg(constructor), DecodedOperand::U8(2)],
        );
        self.emit(
            "SelectObject",
            vec![reg(constructor), reg(receiver), reg(raw_result)],
        );
        self.release_register(raw_result)?;
        self.release_register(message)?;
        self.release_register(receiver)?;
        self.emit("Throw", vec![reg(constructor)]);
        self.release_register(constructor)
    }

    fn emit_binding_initialization(&mut self, name: &str, value: u8) -> Result<(), Error> {
        match self.resolve_binding(name)? {
            BindingLocation::Local {
                environment,
                binding,
            } => {
                if let Some(register) = binding.register {
                    if !self.redirect_last_definition(register, value) {
                        self.emit("Mov", vec![reg(register), reg(value)]);
                    }
                } else {
                    self.emit(
                        "StoreToEnvironment",
                        vec![
                            reg(environment),
                            DecodedOperand::U8(binding.slot),
                            reg(value),
                        ],
                    );
                }
            }
            BindingLocation::Parent { level, binding } => {
                let cached_environment = self.cached_parent_environment(level);
                let environment = if let Some(environment) = cached_environment {
                    environment
                } else {
                    let environment = self.alloc_register()?;
                    self.emit_get_environment(environment, level)?;
                    environment
                };
                self.emit(
                    "StoreToEnvironment",
                    vec![
                        reg(environment),
                        DecodedOperand::U8(binding.slot),
                        reg(value),
                    ],
                );
                if cached_environment.is_none() {
                    self.release_register(environment)?;
                }
            }
            BindingLocation::Global => {
                let global = self.alloc_register()?;
                self.emit("GetGlobalObject", vec![reg(global)]);
                self.emit_put_by_id(global, value, name)?;
                self.release_register(global)?;
            }
        }
        Ok(())
    }

    fn emit_tdz_check(&mut self, value: u8, kind: BindingKind) {
        if kind.has_tdz() {
            self.emit("ThrowIfEmpty", vec![reg(value), reg(value)]);
        }
    }

    fn resolve_binding(&self, name: &str) -> Result<BindingLocation, Error> {
        if let Some(location) = self.resolve_exact_binding(name)? {
            return Ok(location);
        }
        if name == "arguments"
            && let Some(location) = self.resolve_exact_binding(LEXICAL_ARGUMENTS_BINDING)?
        {
            return Ok(location);
        }
        Ok(BindingLocation::Global)
    }

    fn resolve_exact_binding(&self, name: &str) -> Result<Option<BindingLocation>, Error> {
        let mut current = self.scope.as_ref();
        let mut level = 0u16;
        while let Some(scope) = current {
            if let Some(binding) = scope.bindings.get(name) {
                if scope.function_id == self.current_function_id {
                    return Ok(Some(BindingLocation::Local {
                        environment: scope.environment_register,
                        binding: *binding,
                    }));
                }
                if binding.register.is_some() {
                    return Err(Error::Bytecode(format!(
                        "native compiler failed to environment-capture `{name}`"
                    )));
                }
                return Ok(Some(BindingLocation::Parent {
                    level: u8::try_from(level).map_err(|_| {
                        Error::Unsupported(
                            "closures nested more than 256 lexical levels are not supported".into(),
                        )
                    })?,
                    binding: *binding,
                }));
            }
            if scope.function_id != self.current_function_id {
                level += 1;
            }
            current = scope.parent.as_ref();
        }
        Ok(None)
    }

    fn environment_register(&self) -> Result<u8, Error> {
        self.environment_register
            .ok_or_else(|| Error::Bytecode("native compiler has no active environment".into()))
    }

    fn emit_get_environment(&mut self, output: u8, level: u8) -> Result<(), Error> {
        if self.version >= 98 {
            self.emit(
                "GetParentEnvironment",
                vec![reg(output), DecodedOperand::U8(level)],
            );
        } else {
            self.emit(
                "GetEnvironment",
                vec![reg(output), DecodedOperand::U8(level)],
            );
        }
        Ok(())
    }

    fn cached_parent_environment(&self, level: u8) -> Option<u8> {
        (level == 0)
            .then_some(self.parent_environment_register)
            .flatten()
    }

    fn compile_unary(&mut self, operator: UnaryOp, argument: &Expr) -> Result<u8, Error> {
        if operator == UnaryOp::Delete {
            return self.compile_delete(argument);
        }
        if operator == UnaryOp::TypeOf
            && let Expr::Ident(identifier) = argument
            && matches!(
                self.resolve_binding(identifier.sym.as_ref())?,
                BindingLocation::Global
            )
        {
            let value = self.alloc_register()?;
            self.emit("GetGlobalObject", vec![reg(value)]);
            self.emit_get_by_id(value, value, identifier.sym.as_ref(), false)?;
            self.emit("TypeOf", vec![reg(value), reg(value)]);
            return Ok(value);
        }
        let value = self.compile_expression(argument)?;
        let opcode = match operator {
            UnaryOp::Minus => "Negate",
            UnaryOp::Plus => "ToNumber",
            UnaryOp::Bang => "Not",
            UnaryOp::Tilde => "BitNot",
            UnaryOp::TypeOf => "TypeOf",
            UnaryOp::Void => {
                self.emit("LoadConstUndefined", vec![reg(value)]);
                return Ok(value);
            }
            UnaryOp::Delete => unreachable!("delete was handled before evaluating its operand"),
        };
        self.emit(opcode, vec![reg(value), reg(value)]);
        Ok(value)
    }

    fn compile_delete(&mut self, argument: &Expr) -> Result<u8, Error> {
        if let Expr::Paren(parenthesized) = argument {
            return self.compile_delete(&parenthesized.expr);
        }
        let Expr::Member(member) = argument else {
            return Err(Error::Unsupported(
                "delete currently requires a property reference".into(),
            ));
        };
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                if self.version >= 98 {
                    let key = self.compile_string_value(property.sym.as_ref())?;
                    self.emit_delete_by_val(object, key);
                    self.release_register(key)?;
                } else {
                    let id = self.intern_identifier(property.sym.as_ref())?;
                    if let Ok(id) = u16::try_from(id) {
                        self.emit(
                            "DelById",
                            vec![reg(object), reg(object), DecodedOperand::U16(id)],
                        );
                    } else {
                        self.emit(
                            "DelByIdLong",
                            vec![reg(object), reg(object), DecodedOperand::U32(id)],
                        );
                    }
                }
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                self.emit_delete_by_val(object, key);
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties cannot be deleted".into(),
                ));
            }
        }
        Ok(object)
    }

    fn emit_delete_by_val(&mut self, object: u8, key: u8) {
        let mut operands = vec![reg(object), reg(object), reg(key)];
        if self.version >= 98 {
            operands.push(DecodedOperand::U8(u8::from(self.current_function_strict)));
        }
        self.emit("DelByVal", operands);
    }

    fn compile_member_read(&mut self, member: &MemberExpr) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                self.emit_get_by_id(object, object, property.sym.as_ref(), false)?;
            }
            MemberProp::Computed(property) => {
                if let Expr::Lit(Lit::Str(name)) = &*property.expr
                    && let Some(name) = name.value.as_str()
                {
                    self.emit_get_by_id(object, object, name, false)?;
                } else {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(object), reg(object), reg(key)]);
                    self.release_register(key)?;
                }
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    fn compile_assignment(&mut self, target: &AssignTarget, value: &Expr) -> Result<u8, Error> {
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring assignment is not supported by native compilation yet".into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let value = self.compile_expression(value)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), value)?;
                Ok(value)
            }
            SimpleAssignTarget::Member(member) => self.compile_member_assignment(member, value),
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_assignment(&nested, value)
            }
            _ => Err(Error::Unsupported(
                "this assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    fn compile_compound_assignment(
        &mut self,
        operator: AssignOp,
        target: &AssignTarget,
        right: &Expr,
    ) -> Result<u8, Error> {
        if matches!(
            operator,
            AssignOp::AndAssign | AssignOp::OrAssign | AssignOp::NullishAssign
        ) {
            return self.compile_logical_assignment(operator, target, right);
        }
        let binary = operator.to_update().ok_or_else(|| {
            Error::Unsupported(format!(
                "assignment operator `{operator}` is not supported by native compilation yet"
            ))
        })?;
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring compound assignment is not supported by native compilation yet"
                    .into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let current = self.compile_identifier(identifier.id.sym.as_ref())?;
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(binary, current, right)?;
                self.release_register(right)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), current)?;
                Ok(current)
            }
            SimpleAssignTarget::Member(member) => {
                self.compile_member_compound_assignment(member, binary, right)
            }
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_compound_assignment(operator, &nested, right)
            }
            _ => Err(Error::Unsupported(
                "this compound assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    fn compile_logical_assignment(
        &mut self,
        operator: AssignOp,
        target: &AssignTarget,
        right: &Expr,
    ) -> Result<u8, Error> {
        let AssignTarget::Simple(target) = target else {
            return Err(Error::Unsupported(
                "destructuring logical assignment is not supported by native compilation yet"
                    .into(),
            ));
        };
        match target {
            SimpleAssignTarget::Ident(identifier) => {
                let current = self.compile_identifier(identifier.id.sym.as_ref())?;
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_identifier_store(identifier.id.sym.as_ref(), right)?;
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                Ok(current)
            }
            SimpleAssignTarget::Member(member) => {
                self.compile_member_logical_assignment(member, operator, right)
            }
            SimpleAssignTarget::Paren(paren) => {
                let nested = AssignTarget::try_from(paren.expr.clone()).map_err(|_| {
                    Error::Unsupported("invalid parenthesized assignment target".into())
                })?;
                self.compile_logical_assignment(operator, &nested, right)
            }
            _ => Err(Error::Unsupported(
                "this logical assignment target is not supported by native compilation yet".into(),
            )),
        }
    }

    fn compile_member_logical_assignment(
        &mut self,
        member: &MemberExpr,
        operator: AssignOp,
        right: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_put_by_id(object, right, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                let end = self.new_label();
                self.emit_logical_assignment_guard(operator, current, end)?;
                let right = self.compile_expression(right)?;
                self.emit_put_by_val(object, key, right);
                self.emit("Mov", vec![reg(current), reg(right)]);
                self.release_register(right)?;
                self.mark_label(end)?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property assignment is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    fn emit_logical_assignment_guard(
        &mut self,
        operator: AssignOp,
        current: u8,
        end: usize,
    ) -> Result<(), Error> {
        match operator {
            AssignOp::AndAssign => self.emit_branch("JmpFalseLong", end, Some(current)),
            AssignOp::OrAssign => self.emit_branch("JmpTrueLong", end, Some(current)),
            AssignOp::NullishAssign => {
                let assign = self.new_label();
                self.emit_branch("JmpUndefinedLong", assign, Some(current));
                let is_null = self.alloc_register()?;
                self.emit("LoadConstNull", vec![reg(is_null)]);
                self.emit("StrictEq", vec![reg(is_null), reg(current), reg(is_null)]);
                self.emit_branch("JmpFalseLong", end, Some(is_null));
                self.release_register(is_null)?;
                self.mark_label(assign)?;
            }
            _ => {
                return Err(Error::Bytecode(
                    "native compiler used a non-logical assignment guard".into(),
                ));
            }
        }
        Ok(())
    }

    fn compile_member_compound_assignment(
        &mut self,
        member: &MemberExpr,
        operator: BinaryOp,
        right: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(operator, current, right)?;
                self.release_register(right)?;
                self.emit_put_by_id(object, current, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                let right = self.compile_expression(right)?;
                self.emit_binary_operation(operator, current, right)?;
                self.release_register(right)?;
                self.emit_put_by_val(object, key, current);
                self.emit("Mov", vec![reg(object), reg(current)]);
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property assignment is not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    fn compile_update(
        &mut self,
        operator: UpdateOp,
        prefix: bool,
        argument: &Expr,
    ) -> Result<u8, Error> {
        let opcode = match operator {
            UpdateOp::PlusPlus => "Inc",
            UpdateOp::MinusMinus => "Dec",
        };
        match argument {
            Expr::Ident(identifier) => {
                let current = self.compile_identifier(identifier.sym.as_ref())?;
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_identifier_store(identifier.sym.as_ref(), updated)?;
                if prefix {
                    self.emit("Mov", vec![reg(current), reg(updated)]);
                }
                self.release_register(updated)?;
                Ok(current)
            }
            Expr::Member(member) => self.compile_member_update(member, opcode, prefix),
            Expr::Paren(paren) => self.compile_update(operator, prefix, &paren.expr),
            _ => Err(Error::Unsupported(
                "this update target is not supported by native compilation yet".into(),
            )),
        }
    }

    /// A postfix update evaluates to the old value converted to a number (or
    /// BigInt), so `null++` is 0. As in hermesc, the conversion happens once,
    /// before the increment.
    fn emit_postfix_old_value(&mut self, current: u8, prefix: bool) {
        if !prefix {
            self.emit("ToNumeric", vec![reg(current), reg(current)]);
        }
    }

    fn compile_member_update(
        &mut self,
        member: &MemberExpr,
        opcode: &str,
        prefix: bool,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let current = self.alloc_register()?;
                self.emit_get_by_id(current, object, property.sym.as_ref(), false)?;
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_put_by_id(object, updated, property.sym.as_ref())?;
                self.emit(
                    "Mov",
                    vec![reg(object), reg(if prefix { updated } else { current })],
                );
                self.release_register(updated)?;
                self.release_register(current)?;
            }
            MemberProp::Computed(property) => {
                let key = self.compile_expression(&property.expr)?;
                let current = self.alloc_register()?;
                self.emit("GetByVal", vec![reg(current), reg(object), reg(key)]);
                self.emit_postfix_old_value(current, prefix);
                let updated = self.alloc_register()?;
                self.emit(opcode, vec![reg(updated), reg(current)]);
                self.emit_put_by_val(object, key, updated);
                self.emit(
                    "Mov",
                    vec![reg(object), reg(if prefix { updated } else { current })],
                );
                self.release_register(updated)?;
                self.release_register(current)?;
                self.release_register(key)?;
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private property updates are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    fn compile_member_assignment(
        &mut self,
        member: &MemberExpr,
        value: &Expr,
    ) -> Result<u8, Error> {
        let object = self.compile_expression(&member.obj)?;
        match &member.prop {
            MemberProp::Ident(property) => {
                let value = self.compile_expression(value)?;
                let source = self.take_last_move(value).unwrap_or(value);
                self.emit_put_by_id(object, source, property.sym.as_ref())?;
                self.emit("Mov", vec![reg(object), reg(source)]);
                self.release_register(value)?;
            }
            MemberProp::Computed(property) => {
                if let Expr::Lit(Lit::Str(name)) = &*property.expr
                    && let Some(name) = name.value.as_str()
                {
                    let value = self.compile_expression(value)?;
                    let source = self.take_last_move(value).unwrap_or(value);
                    self.emit_put_by_id(object, source, name)?;
                    self.emit("Mov", vec![reg(object), reg(source)]);
                    self.release_register(value)?;
                } else {
                    let key = self.compile_expression(&property.expr)?;
                    let value = self.compile_expression(value)?;
                    let source = self.take_last_move(value).unwrap_or(value);
                    self.emit_put_by_val(object, key, source);
                    self.emit("Mov", vec![reg(object), reg(source)]);
                    self.release_register(value)?;
                    self.release_register(key)?;
                }
            }
            MemberProp::PrivateName(_) => {
                return Err(Error::Unsupported(
                    "private properties are not supported by native compilation yet".into(),
                ));
            }
        }
        Ok(object)
    }

    fn compile_call(&mut self, call: &swc_core::ecma::ast::CallExpr) -> Result<u8, Error> {
        let Callee::Expr(callee) = &call.callee else {
            return Err(Error::Unsupported(
                "super and import calls are not supported by native compilation yet".into(),
            ));
        };
        if matches!(&**callee, Expr::Ident(identifier) if identifier.sym == "eval") {
            return Err(Error::Unsupported(
                "direct eval is not supported by native compilation yet".into(),
            ));
        }

        let (result, function, this_value) = if let Expr::Member(member) = &**callee {
            let this_value = self.compile_expression(&member.obj)?;
            let function = self.alloc_register()?;
            match &member.prop {
                MemberProp::Ident(property) => {
                    self.emit_get_by_id(function, this_value, property.sym.as_ref(), false)?;
                }
                MemberProp::Computed(property) => {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(function), reg(this_value), reg(key)]);
                    self.release_register(key)?;
                }
                MemberProp::PrivateName(_) => {
                    return Err(Error::Unsupported(
                        "private method calls are not supported by native compilation yet".into(),
                    ));
                }
            }
            (this_value, function, this_value)
        } else {
            let function = self.compile_expression(callee)?;
            let this_value = self.alloc_register()?;
            self.emit("LoadConstUndefined", vec![reg(this_value)]);
            (function, function, this_value)
        };

        let requires_apply =
            call.args.iter().any(|argument| argument.spread.is_some()) || call.args.len() > 254;
        if requires_apply {
            let arguments = self.compile_spread_arguments(&call.args)?;
            let output = self.emit_builtin_call("apply", &[function, arguments, this_value])?;
            self.emit("Mov", vec![reg(result), reg(output)]);
            self.release_register(output)?;
            self.release_register(arguments)?;
            if function != result {
                self.release_register(function)?;
            } else {
                self.release_register(this_value)?;
            }
            return Ok(result);
        }

        let mut arguments = Vec::with_capacity(call.args.len());
        for argument in &call.args {
            arguments.push(self.compile_expression(&argument.expr)?);
        }
        self.emit_call_into(result, function, this_value, &arguments)?;
        while let Some(argument) = arguments.pop() {
            self.release_register(argument)?;
        }
        if function != result {
            self.release_register(function)?;
        } else {
            self.release_register(this_value)?;
        }
        Ok(result)
    }

    /// Call `function` with `this_value` and `arguments`, returning the result
    /// in a newly allocated register.
    fn emit_call(&mut self, function: u8, this_value: u8, arguments: &[u8]) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        self.emit_call_into(output, function, this_value, arguments)?;
        Ok(output)
    }

    fn emit_call_into(
        &mut self,
        output: u8,
        function: u8,
        this_value: u8,
        arguments: &[u8],
    ) -> Result<(), Error> {
        let argument_count = u32::try_from(arguments.len() + 1)
            .map_err(|_| Error::Unsupported("too many call arguments".into()))?;
        self.max_call_arguments = self.max_call_arguments.max(
            u16::try_from(argument_count)
                .map_err(|_| Error::Unsupported("too many call arguments".into()))?,
        );
        if arguments.len() <= 3 {
            // Direct calls encode their inputs explicitly. Fold a consecutive
            // suffix of argument copies, then the receiver and callee copies.
            let mut argument_sources = arguments.to_vec();
            for source in argument_sources.iter_mut().rev() {
                *source = self.take_last_move(*source).unwrap_or(*source);
            }
            let this_value = self.take_last_move(this_value).unwrap_or(this_value);
            let function = self.take_last_move(function).unwrap_or(function);
            let mut operands = vec![reg(output), reg(function), reg(this_value)];
            operands.extend(argument_sources.into_iter().map(reg));
            let opcode = match arguments.len() {
                0 => "Call1",
                1 => "Call2",
                2 => "Call3",
                3 => "Call4",
                _ => unreachable!(),
            };
            self.emit(opcode, operands);
        } else {
            self.emit_frame_move(this_value, 0);
            for (index, argument) in arguments.iter().enumerate() {
                self.emit_frame_move(
                    *argument,
                    u16::try_from(index + 1)
                        .map_err(|_| Error::Unsupported("too many call arguments".into()))?,
                );
            }
            if let Ok(argument_count) = u8::try_from(argument_count) {
                self.emit(
                    "Call",
                    vec![
                        reg(output),
                        reg(function),
                        DecodedOperand::U8(argument_count),
                    ],
                );
            } else {
                self.emit(
                    "CallLong",
                    vec![
                        reg(output),
                        reg(function),
                        DecodedOperand::U32(argument_count),
                    ],
                );
            }
        }
        Ok(())
    }

    /// Compile a template literal as hermesc does: `HermesInternal.concat`
    /// called on the first string with the substitutions and the remaining
    /// non-empty strings, so each substitution is converted with ToString.
    fn compile_template(&mut self, template: &Tpl) -> Result<u8, Error> {
        let cooked = |element: &TplElement| {
            element.cooked.clone().ok_or_else(|| {
                Error::Parse("invalid escape sequence in an untagged template literal".into())
            })
        };
        let (first, rest) = template
            .quasis
            .split_first()
            .ok_or_else(|| Error::Parse("template literal without strings".into()))?;
        let result = self.compile_wtf8_string_value(&cooked(first)?)?;
        if template.exprs.is_empty() {
            return Ok(result);
        }
        let mut arguments = Vec::with_capacity(template.exprs.len() * 2);
        for (substitution, element) in template.exprs.iter().zip(rest) {
            arguments.push(self.compile_expression(substitution)?);
            let string = cooked(element)?;
            if !string.is_empty() {
                arguments.push(self.compile_wtf8_string_value(&string)?);
            }
        }
        let concat = self.alloc_register()?;
        self.emit("GetGlobalObject", vec![reg(concat)]);
        self.emit_get_by_id(concat, concat, "HermesInternal", true)?;
        self.emit_get_by_id(concat, concat, "concat", false)?;
        let output = self.emit_call(concat, result, &arguments)?;
        self.emit("Mov", vec![reg(result), reg(output)]);
        self.release_register(output)?;
        self.release_register(concat)?;
        while let Some(argument) = arguments.pop() {
            self.release_register(argument)?;
        }
        Ok(result)
    }

    /// Compile a tagged template as hermesc does. The getTemplateObject
    /// builtin builds the frozen strings array, cached by an id that hermesc
    /// shares between templates with the same raw strings. It runs before the
    /// substitutions and the tag, as in hermesc.
    fn compile_tagged_template(&mut self, tagged: &TaggedTpl) -> Result<u8, Error> {
        let template = &tagged.tpl;
        // The raw value keeps the source's line terminators; the template
        // raw value normalises CR and CRLF to LF.
        let raws = template
            .quasis
            .iter()
            .map(|element| element.raw.replace("\r\n", "\n").replace('\r', "\n"))
            .collect::<Vec<_>>();
        let next_id = u32::try_from(self.template_object_ids.len())
            .map_err(|_| Error::Unsupported("too many tagged templates".into()))?;
        let id = *self
            .template_object_ids
            .entry(raws.clone())
            .or_insert(next_id);
        let dup = template.quasis.iter().zip(&raws).all(|(element, raw)| {
            element.cooked.as_ref().and_then(|cooked| cooked.as_str()) == Some(raw.as_str())
        });

        let result = self.alloc_register()?;
        let mut strings = Vec::with_capacity(raws.len() * 2 + 2);
        let id_register = self.alloc_register()?;
        self.emit_number(id_register, f64::from(id));
        strings.push(id_register);
        let dup_register = self.alloc_register()?;
        self.emit(
            if dup {
                "LoadConstTrue"
            } else {
                "LoadConstFalse"
            },
            vec![reg(dup_register)],
        );
        strings.push(dup_register);
        for raw in &raws {
            strings.push(self.compile_string_value(raw)?);
        }
        if !dup {
            for element in &template.quasis {
                strings.push(match &element.cooked {
                    Some(cooked) => self.compile_wtf8_string_value(cooked)?,
                    None => {
                        let undefined = self.alloc_register()?;
                        self.emit("LoadConstUndefined", vec![reg(undefined)]);
                        undefined
                    }
                });
            }
        }
        let object = self.emit_builtin_call("getTemplateObject", &strings)?;
        self.emit("Mov", vec![reg(result), reg(object)]);
        self.release_register(object)?;
        while let Some(string) = strings.pop() {
            self.release_register(string)?;
        }

        let mut arguments = vec![result];
        for substitution in &template.exprs {
            arguments.push(self.compile_expression(substitution)?);
        }
        let (function, this_value) = if let Expr::Member(member) = &*tagged.tag {
            let this_value = self.compile_expression(&member.obj)?;
            let function = self.alloc_register()?;
            match &member.prop {
                MemberProp::Ident(property) => {
                    self.emit_get_by_id(function, this_value, property.sym.as_ref(), false)?;
                }
                MemberProp::Computed(property) => {
                    let key = self.compile_expression(&property.expr)?;
                    self.emit("GetByVal", vec![reg(function), reg(this_value), reg(key)]);
                    self.release_register(key)?;
                }
                MemberProp::PrivateName(_) => {
                    return Err(Error::Unsupported(
                        "private method tags are not supported by native compilation yet".into(),
                    ));
                }
            }
            (function, this_value)
        } else {
            let function = self.compile_expression(&tagged.tag)?;
            let this_value = self.alloc_register()?;
            self.emit("LoadConstUndefined", vec![reg(this_value)]);
            (function, this_value)
        };
        let output = self.emit_call(function, this_value, &arguments)?;
        self.emit("Mov", vec![reg(result), reg(output)]);
        self.release_register(output)?;
        // The member form allocated `this` first.
        if function > this_value {
            self.release_register(function)?;
            self.release_register(this_value)?;
        } else {
            self.release_register(this_value)?;
            self.release_register(function)?;
        }
        while arguments.len() > 1 {
            self.release_register(arguments.pop().unwrap())?;
        }
        Ok(result)
    }

    fn emit_create_this(&mut self, receiver: u8, constructor: u8) -> Result<(), Error> {
        if self.version >= 98 {
            let cache = self.alloc_cache()?;
            self.emit(
                "CreateThisForNew",
                vec![reg(receiver), reg(constructor), DecodedOperand::U8(cache)],
            );
        } else {
            self.emit_get_by_id(receiver, constructor, "prototype", false)?;
            self.emit(
                "CreateThis",
                vec![reg(receiver), reg(receiver), reg(constructor)],
            );
        }
        Ok(())
    }

    fn compile_new(&mut self, expression: &swc_core::ecma::ast::NewExpr) -> Result<u8, Error> {
        let arguments = expression.args.as_deref().unwrap_or_default();
        let requires_apply =
            arguments.iter().any(|argument| argument.spread.is_some()) || arguments.len() > 254;
        if requires_apply {
            let constructor = self.compile_expression(&expression.callee)?;
            let arguments = self.compile_spread_arguments(arguments)?;
            let output = self.emit_builtin_call("apply", &[constructor, arguments])?;
            self.emit("Mov", vec![reg(constructor), reg(output)]);
            self.release_register(output)?;
            self.release_register(arguments)?;
            return Ok(constructor);
        }
        let argument_count = u8::try_from(arguments.len() + 1).map_err(|_| {
            Error::Unsupported("constructors with more than 254 arguments are not supported".into())
        })?;
        self.max_call_arguments = self.max_call_arguments.max(u16::from(argument_count));

        let constructor = self.compile_expression(&expression.callee)?;
        let receiver = self.alloc_register()?;
        self.emit_create_this(receiver, constructor)?;

        let mut values = Vec::with_capacity(arguments.len());
        for argument in arguments {
            values.push(self.compile_expression(&argument.expr)?);
        }
        self.emit_frame_move(receiver, 0);
        for (index, value) in values.iter().enumerate() {
            self.emit_frame_move(
                *value,
                u16::try_from(index + 1).expect("constructor argument count fits u16"),
            );
        }

        let raw_result = self.alloc_register()?;
        self.emit(
            "Construct",
            vec![
                reg(raw_result),
                reg(constructor),
                DecodedOperand::U8(argument_count),
            ],
        );
        self.emit(
            "SelectObject",
            vec![reg(constructor), reg(receiver), reg(raw_result)],
        );
        self.release_register(raw_result)?;
        while let Some(value) = values.pop() {
            self.release_register(value)?;
        }
        self.release_register(receiver)?;
        Ok(constructor)
    }

    fn compile_spread_arguments(
        &mut self,
        arguments: &[swc_core::ecma::ast::ExprOrSpread],
    ) -> Result<u8, Error> {
        let output = self.alloc_register()?;
        self.emit("NewArray", vec![reg(output), DecodedOperand::U16(0)]);
        let next_index = self.alloc_register()?;
        self.emit("LoadConstZero", vec![reg(next_index)]);
        for argument in arguments {
            let value = self.compile_expression(&argument.expr)?;
            if argument.spread.is_some() {
                let updated =
                    self.emit_builtin_call("arraySpread", &[output, value, next_index])?;
                self.emit("Mov", vec![reg(next_index), reg(updated)]);
                self.release_register(updated)?;
            } else {
                self.emit_define_own(output, value, next_index);
                self.emit("Inc", vec![reg(next_index), reg(next_index)]);
            }
            self.release_register(value)?;
        }
        self.release_register(next_index)?;
        Ok(output)
    }

    fn emit_get_by_id(
        &mut self,
        output: u8,
        object: u8,
        name: &str,
        checked: bool,
    ) -> Result<(), Error> {
        let object = if output == object {
            // The read overwrites the copy, so its destination cannot have a
            // later use as the original object.
            self.take_last_move(object).unwrap_or(object)
        } else {
            object
        };
        let id = self.intern_identifier(name)?;
        let cache = self.alloc_cache()?;
        let (short, long) = if checked {
            ("TryGetById", "TryGetByIdLong")
        } else {
            ("GetById", "GetByIdLong")
        };
        if !checked && let Ok(id) = u8::try_from(id) {
            self.emit(
                "GetByIdShort",
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U8(id),
                ],
            );
        } else if let Ok(id) = u16::try_from(id) {
            self.emit(
                short,
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U16(id),
                ],
            );
        } else {
            self.emit(
                long,
                vec![
                    reg(output),
                    reg(object),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U32(id),
                ],
            );
        }
        Ok(())
    }

    fn strict_or_loose_opcode(&self, base: &str) -> String {
        if self.version < 98 {
            return base.into();
        }
        let mode = if self.current_function_strict {
            "Strict"
        } else {
            "Loose"
        };
        format!("{base}{mode}")
    }

    fn emit_put_by_id(&mut self, object: u8, value: u8, name: &str) -> Result<(), Error> {
        let id = self.intern_identifier(name)?;
        let cache = self.alloc_cache()?;
        let opcode = self.strict_or_loose_opcode("PutById");
        if let Ok(id) = u16::try_from(id) {
            self.emit(
                &opcode,
                vec![
                    reg(object),
                    reg(value),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U16(id),
                ],
            );
        } else {
            self.emit(
                &format!("{opcode}Long"),
                vec![
                    reg(object),
                    reg(value),
                    DecodedOperand::U8(cache),
                    DecodedOperand::U32(id),
                ],
            );
        }
        Ok(())
    }

    fn emit_put_by_val(&mut self, object: u8, key: u8, value: u8) {
        let opcode = self.strict_or_loose_opcode("PutByVal");
        self.emit(&opcode, vec![reg(object), reg(key), reg(value)]);
    }

    fn emit_load_string(&mut self, output: u8, id: u32) {
        if let Ok(id) = u16::try_from(id) {
            self.emit(
                "LoadConstString",
                vec![reg(output), DecodedOperand::U16(id)],
            );
        } else {
            self.emit(
                "LoadConstStringLongIndex",
                vec![reg(output), DecodedOperand::U32(id)],
            );
        }
    }

    /// Compile a regex literal into the module's regexp table, sharing one
    /// entry between identical literals as hermesc does, and return the
    /// pattern string, flags string and regexp ids for `CreateRegExp`.
    fn reg_exp_operands(&mut self, pattern: &str, flags: &str) -> Result<[u32; 3], Error> {
        let key = (pattern.to_owned(), flags.to_owned());
        let id = match self.reg_exp_ids.get(&key) {
            Some(id) => *id,
            None => {
                let compiled = mercury_regex::compile_str(pattern, flags).map_err(|error| {
                    Error::Parse(format!(
                        "invalid regular expression /{pattern}/{flags}: {error}"
                    ))
                })?;
                let id = u32::try_from(self.reg_exps.len())
                    .map_err(|_| Error::Unsupported("too many regular expressions".into()))?;
                self.reg_exps.push(compiled);
                self.reg_exp_ids.insert(key, id);
                id
            }
        };
        let pattern = self.intern(pattern.into(), StringKind::String)?;
        let flags = self.intern(flags.into(), StringKind::String)?;
        Ok([pattern, flags, id])
    }

    /// Named groups aren't in regex bytecode: like hermesc, pass the new
    /// RegExp a `{name: groupNumber}` object through `initRegexNamedGroups`.
    fn emit_regex_group_names(&mut self, regex: u8, id: u32) -> Result<(), Error> {
        let names = self.reg_exps[id as usize].group_names.clone();
        if names.is_empty() {
            return Ok(());
        }
        let groups = self.alloc_register()?;
        self.emit("NewObject", vec![reg(groups)]);
        for (name, number) in names {
            let name = match String::from_utf16(&name) {
                Ok(name) => HbcString::from(name),
                Err(_) => HbcString::Utf16(name),
            };
            let key = self.compile_hbc_string_value(name)?;
            let value = self.alloc_register()?;
            self.emit_number(value, f64::from(number));
            self.emit_define_own(groups, value, key);
            self.release_register(value)?;
            self.release_register(key)?;
        }
        let result = self.emit_builtin_call("initRegexNamedGroups", &[regex, groups])?;
        self.release_register(result)?;
        self.release_register(groups)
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

    fn propagate_register_copies(&mut self, spec: &BytecodeSpec) -> Result<(), Error> {
        if self.instructions.is_empty() {
            return Ok(());
        }
        let definitions = spec
            .instructions
            .iter()
            .map(|definition| (definition.name.as_str(), definition))
            .collect::<HashMap<_, _>>();
        let register = |operand: &DecodedOperand| match operand {
            DecodedOperand::U8(value) => Some(u32::from(*value)),
            DecodedOperand::U16(value) => Some(u32::from(*value)),
            DecodedOperand::U32(value) => Some(*value),
            _ => None,
        };
        let mut uses = HashMap::<u32, usize>::new();
        for instruction in &self.instructions {
            let definition = definitions.get(instruction.name.as_str()).ok_or_else(|| {
                Error::Bytecode(format!(
                    "embedded HBC 96 spec has no {} instruction",
                    instruction.name
                ))
            })?;
            let defines_output = defines_first_register(&instruction.name);
            for (index, (operand, operand_spec)) in instruction
                .operands
                .iter()
                .zip(&definition.operands)
                .enumerate()
            {
                if operand_spec.kind.starts_with("Reg")
                    && !(index == 0 && defines_output)
                    && let Some(register) = register(operand)
                {
                    *uses.entry(register).or_default() += 1;
                }
            }
        }
        let block_starts = self
            .labels
            .iter()
            .flatten()
            .copied()
            .collect::<HashSet<_>>();
        let frame_moves = self
            .frame_moves
            .iter()
            .map(|pending| pending.instruction)
            .collect::<HashSet<_>>();
        let mut removed = vec![false; self.instructions.len()];
        for index in 0..self.instructions.len() {
            let instruction = &self.instructions[index];
            if !matches!(instruction.name.as_str(), "Mov" | "MovLong")
                || frame_moves.contains(&index)
            {
                continue;
            }
            let (Some(destination), Some(source)) = (
                register(&instruction.operands[0]),
                register(&instruction.operands[1]),
            ) else {
                continue;
            };
            if destination == source || uses.get(&destination) != Some(&1) {
                continue;
            }
            for use_index in index + 1..self.instructions.len() {
                if block_starts.contains(&use_index) {
                    break;
                }
                let user = &mut self.instructions[use_index];
                let definition = definitions[user.name.as_str()];
                let defines_output = defines_first_register(&user.name);
                let output = if defines_output {
                    register(&user.operands[0])
                } else {
                    None
                };
                let reads_destination = user
                    .operands
                    .iter()
                    .zip(&definition.operands)
                    .enumerate()
                    .any(|(operand_index, (operand, operand_spec))| {
                        operand_spec.kind.starts_with("Reg")
                            && !(operand_index == 0 && defines_output)
                            && register(operand) == Some(destination)
                    });
                if reads_destination && output != Some(source) {
                    for (operand_index, (operand, operand_spec)) in user
                        .operands
                        .iter_mut()
                        .zip(&definition.operands)
                        .enumerate()
                    {
                        if operand_spec.kind.starts_with("Reg")
                            && !(operand_index == 0 && defines_output)
                            && register(operand) == Some(destination)
                        {
                            *operand = match operand {
                                DecodedOperand::U8(_) => {
                                    DecodedOperand::U8(u8::try_from(source).map_err(|_| {
                                        Error::Bytecode(
                                            "propagated register does not fit Reg8".into(),
                                        )
                                    })?)
                                }
                                DecodedOperand::U16(_) => {
                                    DecodedOperand::U16(u16::try_from(source).map_err(|_| {
                                        Error::Bytecode(
                                            "propagated register does not fit Reg16".into(),
                                        )
                                    })?)
                                }
                                DecodedOperand::U32(_) => DecodedOperand::U32(source),
                                _ => unreachable!(),
                            };
                        }
                    }
                    *uses.get_mut(&destination).expect("one destination use") -= 1;
                    *uses.entry(source).or_default() += 1;
                    *uses.get_mut(&source).expect("move source use") -= 1;
                    removed[index] = true;
                    break;
                }
                if output == Some(source) || output == Some(destination) {
                    break;
                }
            }
        }
        self.remove_instructions(removed)
    }

    fn coalesce_register_moves(&mut self, spec: &BytecodeSpec) -> Result<(), Error> {
        if self.instructions.is_empty() {
            return Ok(());
        }
        let definitions = spec
            .instructions
            .iter()
            .map(|definition| (definition.name.as_str(), definition))
            .collect::<HashMap<_, _>>();
        let register = |operand: &DecodedOperand| match operand {
            DecodedOperand::U8(value) => Some(u32::from(*value)),
            DecodedOperand::U16(value) => Some(u32::from(*value)),
            DecodedOperand::U32(value) => Some(*value),
            _ => None,
        };
        let mut source_uses = HashMap::<u32, usize>::new();
        for instruction in &self.instructions {
            let definition = definitions.get(instruction.name.as_str()).ok_or_else(|| {
                Error::Bytecode(format!(
                    "embedded HBC 96 spec has no {} instruction",
                    instruction.name
                ))
            })?;
            let defines_output = defines_first_register(&instruction.name);
            for (index, (operand, operand_spec)) in instruction
                .operands
                .iter()
                .zip(&definition.operands)
                .enumerate()
            {
                if operand_spec.kind.starts_with("Reg")
                    && !(index == 0 && defines_output)
                    && let Some(register) = register(operand)
                {
                    *source_uses.entry(register).or_default() += 1;
                }
            }
        }

        let block_starts = self
            .labels
            .iter()
            .flatten()
            .copied()
            .collect::<HashSet<_>>();
        let frame_moves = self
            .frame_moves
            .iter()
            .map(|pending| pending.instruction)
            .collect::<HashSet<_>>();
        let exception_live = self.exception_live_registers(spec)?;
        let mut last_assignment = HashMap::<u32, usize>::new();
        let mut last_use = HashMap::<u32, usize>::new();
        let mut removed = vec![false; self.instructions.len()];
        let mut block_start = 0;
        for index in 0..self.instructions.len() {
            if block_starts.contains(&index) {
                block_start = index;
            }
            let candidate = {
                let instruction = &self.instructions[index];
                if matches!(instruction.name.as_str(), "Mov" | "MovLong")
                    && !frame_moves.contains(&index)
                    && let (Some(destination), Some(source)) = (
                        register(&instruction.operands[0]),
                        register(&instruction.operands[1]),
                    )
                    && destination != source
                    && source_uses.get(&source) == Some(&1)
                    && let Some(&producer) = last_assignment.get(&source)
                    && producer > block_start
                    && last_assignment.get(&destination).copied().unwrap_or(0) < producer
                    && last_use.get(&destination).copied().unwrap_or(0) <= producer
                    && !(producer..index)
                        .any(|instruction| exception_live[instruction].contains(&destination))
                {
                    Some((producer, destination))
                } else {
                    None
                }
            };
            if let Some((producer, destination)) = candidate {
                let destination_operand = &mut self.instructions[producer - 1].operands[0];
                match destination_operand {
                    DecodedOperand::U8(value) => {
                        *value = u8::try_from(destination).map_err(|_| {
                            Error::Bytecode("coalesced register does not fit Reg8".into())
                        })?
                    }
                    DecodedOperand::U16(value) => {
                        *value = u16::try_from(destination).map_err(|_| {
                            Error::Bytecode("coalesced register does not fit Reg16".into())
                        })?
                    }
                    DecodedOperand::U32(value) => *value = destination,
                    _ => {
                        return Err(Error::Bytecode(
                            "coalesced producer has a non-register output".into(),
                        ));
                    }
                }
                removed[index] = true;
                continue;
            }
            let instruction = &self.instructions[index];
            let definition = definitions[instruction.name.as_str()];
            let defines_output = defines_first_register(&instruction.name);
            for (operand_index, (operand, operand_spec)) in instruction
                .operands
                .iter()
                .zip(&definition.operands)
                .enumerate()
            {
                if !operand_spec.kind.starts_with("Reg") {
                    continue;
                }
                let Some(register) = register(operand) else {
                    continue;
                };
                if operand_index == 0 && defines_output {
                    last_assignment.insert(register, index + 1);
                } else {
                    last_use.insert(register, index + 1);
                }
            }
        }

        self.remove_instructions(removed)
    }

    fn remove_instructions(&mut self, removed: Vec<bool>) -> Result<(), Error> {
        if removed.len() != self.instructions.len() {
            return Err(Error::Bytecode(
                "instruction removal map has the wrong length".into(),
            ));
        }
        if !removed.iter().any(|removed| *removed) {
            return Ok(());
        }
        let mut old_to_new = Vec::with_capacity(self.instructions.len() + 1);
        let mut removals = 0;
        for old in 0..=self.instructions.len() {
            old_to_new.push(old - removals);
            if old < removed.len() && removed[old] {
                removals += 1;
            }
        }
        for label in self.labels.iter_mut().flatten() {
            *label = old_to_new[*label];
        }
        for branch in &mut self.branches {
            if removed[branch.instruction] {
                return Err(Error::Bytecode(
                    "instruction removal deleted a pending branch".into(),
                ));
            }
            branch.instruction = old_to_new[branch.instruction];
        }
        for pending in &mut self.frame_moves {
            if removed[pending.instruction] {
                return Err(Error::Bytecode(
                    "instruction removal deleted an outgoing frame move".into(),
                ));
            }
            pending.instruction = old_to_new[pending.instruction];
        }
        let mut index = 0;
        self.instructions.retain(|_| {
            let keep = !removed[index];
            index += 1;
            keep
        });
        Ok(())
    }

    fn exception_live_registers(&self, spec: &BytecodeSpec) -> Result<Vec<HashSet<u32>>, Error> {
        let mut protected_live = vec![HashSet::new(); self.instructions.len()];
        if self.exception_handlers.is_empty() {
            return Ok(protected_live);
        }
        let label_position = |label: usize| {
            self.labels
                .get(label)
                .and_then(|position| *position)
                .ok_or_else(|| Error::Bytecode("control flow has an unresolved label".into()))
        };
        let handlers = self
            .exception_handlers
            .iter()
            .map(|handler| {
                Ok((
                    label_position(handler.start)?,
                    label_position(handler.end)?,
                    label_position(handler.target)?,
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let definitions = spec
            .instructions
            .iter()
            .map(|definition| (definition.name.as_str(), definition))
            .collect::<HashMap<_, _>>();
        let mut successors = vec![Vec::new(); self.instructions.len()];
        let mut uses = vec![HashSet::new(); self.instructions.len()];
        let mut definitions_by_instruction = vec![None; self.instructions.len()];
        for (index, instruction) in self.instructions.iter().enumerate() {
            if index + 1 < self.instructions.len()
                && !matches!(
                    instruction.name.as_str(),
                    "Jmp" | "JmpLong" | "Ret" | "Throw" | "Unreachable"
                )
            {
                successors[index].push(index + 1);
            }
            let definition = definitions.get(instruction.name.as_str()).ok_or_else(|| {
                Error::Bytecode(format!(
                    "embedded HBC 96 spec has no {} instruction",
                    instruction.name
                ))
            })?;
            let defines_output = defines_first_register(&instruction.name);
            for (operand_index, (operand, operand_spec)) in instruction
                .operands
                .iter()
                .zip(&definition.operands)
                .enumerate()
            {
                if !operand_spec.kind.starts_with("Reg") {
                    continue;
                }
                let register = match operand {
                    DecodedOperand::U8(value) => u32::from(*value),
                    DecodedOperand::U16(value) => u32::from(*value),
                    DecodedOperand::U32(value) => *value,
                    _ => continue,
                };
                if operand_index == 0 && defines_output {
                    definitions_by_instruction[index] = Some(register);
                } else {
                    uses[index].insert(register);
                }
            }
        }
        for branch in &self.branches {
            successors[branch.instruction].push(label_position(branch.target)?);
        }
        for &(start, end, target) in &handlers {
            for instruction_successors in &mut successors[start..end] {
                instruction_successors.push(target);
            }
        }

        let mut live_in = vec![HashSet::new(); self.instructions.len()];
        loop {
            let mut changed = false;
            for index in (0..self.instructions.len()).rev() {
                let mut next = HashSet::new();
                for &successor in &successors[index] {
                    if let Some(successor_live) = live_in.get(successor) {
                        next.extend(successor_live.iter().copied());
                    }
                }
                if let Some(definition) = definitions_by_instruction[index] {
                    next.remove(&definition);
                }
                next.extend(uses[index].iter().copied());
                if next != live_in[index] {
                    live_in[index] = next;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for &(start, end, target) in &handlers {
            for protected in &mut protected_live[start..end] {
                protected.extend(live_in[target].iter().copied());
            }
        }
        Ok(protected_live)
    }

    fn resolve_frame_moves(&mut self, frame_size: u16) -> Result<(), Error> {
        if self.frame_moves.is_empty() {
            return Ok(());
        }
        let caller_extra_registers = if self.version >= 98 {
            CALLER_EXTRA_REGISTERS_HBC98
        } else {
            CALLER_EXTRA_REGISTERS_HBC96
        };
        let this_register = frame_size
            .checked_sub(caller_extra_registers + 1)
            .ok_or_else(|| {
                Error::Bytecode("native compiler produced an invalid outgoing frame".into())
            })?;
        for pending in &self.frame_moves {
            let destination = this_register.checked_sub(pending.slot).ok_or_else(|| {
                Error::Bytecode("constructor arguments exceed the outgoing frame".into())
            })?;
            let instruction = &mut self.instructions[pending.instruction];
            if let Ok(destination) = u8::try_from(destination) {
                instruction.operands[0] = DecodedOperand::U8(destination);
            } else {
                let source = match instruction.operands[1] {
                    DecodedOperand::U8(value) => u32::from(value),
                    _ => {
                        return Err(Error::Bytecode(
                            "outgoing frame move has a non-register source".into(),
                        ));
                    }
                };
                instruction.name = "MovLong".into();
                instruction.operands = vec![
                    DecodedOperand::U32(u32::from(destination)),
                    DecodedOperand::U32(source),
                ];
            }
        }
        Ok(())
    }

    fn resolve_branches(&mut self, spec: &BytecodeSpec) -> Result<(), Error> {
        let instruction_offsets = |compiler: &Self| -> Result<Vec<u32>, Error> {
            let mut offsets = Vec::with_capacity(compiler.instructions.len() + 1);
            let mut offset = 0u32;
            for instruction in &compiler.instructions {
                offsets.push(offset);
                let size = encode_instruction(instruction, spec)
                    .map_err(|error| Error::Bytecode(error.to_string()))?
                    .len();
                offset = offset
                    .checked_add(u32::try_from(size).expect("instruction size fits u32"))
                    .ok_or_else(|| Error::Unsupported("function bytecode is too large".into()))?;
            }
            offsets.push(offset);
            Ok(offsets)
        };

        let offsets = loop {
            let offsets = instruction_offsets(self)?;
            let mut narrowed = false;
            for branch in &self.branches {
                let instruction = &mut self.instructions[branch.instruction];
                let Some(short_name) = instruction.name.strip_suffix("Long") else {
                    continue;
                };
                if !spec
                    .instructions
                    .iter()
                    .any(|definition| definition.name == short_name)
                {
                    continue;
                }
                let target_instruction = self
                    .labels
                    .get(branch.target)
                    .and_then(|target| *target)
                    .ok_or_else(|| {
                        Error::Bytecode("native compiler left a label unresolved".into())
                    })?;
                let source = i64::from(offsets[branch.instruction]);
                let target = i64::from(offsets[target_instruction]);
                let displacement = target - source;
                if let Ok(displacement) = i8::try_from(displacement) {
                    instruction.name = short_name.into();
                    instruction.operands[0] = DecodedOperand::I8(displacement);
                    narrowed = true;
                }
            }
            if !narrowed {
                break offsets;
            }
        };

        for branch in &self.branches {
            let target_instruction = self
                .labels
                .get(branch.target)
                .and_then(|target| *target)
                .ok_or_else(|| Error::Bytecode("native compiler left a label unresolved".into()))?;
            let source = i64::from(offsets[branch.instruction]);
            let target = i64::from(offsets[target_instruction]);
            let displacement = i32::try_from(target - source)
                .map_err(|_| Error::Unsupported("branch displacement exceeds HBC 96".into()))?;
            let instruction = &mut self.instructions[branch.instruction];
            instruction.operands[0] = if instruction.name.ends_with("Long") {
                DecodedOperand::I32(displacement)
            } else {
                DecodedOperand::I8(i8::try_from(displacement).map_err(|_| {
                    Error::Bytecode("short branch displacement exceeds HBC 96".into())
                })?)
            };
        }

        let string_switch_instructions = self
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| instruction.name == "StringSwitchImm")
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        for (pending, instruction_index) in self
            .pending_string_switches
            .drain(..)
            .zip(string_switch_instructions.iter().copied())
        {
            let instruction_offset = offsets[instruction_index];
            let default_target = self
                .labels
                .get(pending.default_label)
                .and_then(|target| *target)
                .ok_or_else(|| Error::Bytecode("native compiler left a label unresolved".into()))?;
            let default =
                i32::try_from(i64::from(offsets[default_target]) - i64::from(instruction_offset))
                    .map_err(|_| Error::Unsupported("string switch target exceeds HBC".into()))?;
            // Hermes places the tables right after the opcode bytes, padded
            // to a four-byte boundary; the table offset operand is relative
            // to the instruction start.
            let table_start = (self.string_switch_bytes.len()
                + usize::try_from(offsets[offsets.len() - 1]).unwrap()
                + 3)
                & !3;
            let pad = table_start
                - usize::try_from(offsets[offsets.len() - 1]).unwrap()
                - self.string_switch_bytes.len();
            self.string_switch_bytes
                .resize(self.string_switch_bytes.len() + pad, 0);
            let table_offset = u32::try_from(table_start - instruction_offset as usize)
                .map_err(|_| Error::Unsupported("string switch table offset exceeds HBC".into()))?;
            let mut cases = Vec::with_capacity(pending.cases.len());
            for (string_id, label) in pending.cases {
                let target = self
                    .labels
                    .get(label)
                    .and_then(|target| *target)
                    .ok_or_else(|| {
                        Error::Bytecode("native compiler left a label unresolved".into())
                    })?;
                let displacement =
                    i32::try_from(i64::from(offsets[target]) - i64::from(instruction_offset))
                        .map_err(|_| {
                            Error::Unsupported("string switch target exceeds HBC".into())
                        })?;
                cases.push(crate::ir::RawStringSwitchCase {
                    string_id,
                    displacement,
                });
            }
            self.string_switch_bytes
                .extend_from_slice(&write_string_switch_cases(&cases));
            let instruction = &mut self.instructions[instruction_index];
            instruction.operands[2] = DecodedOperand::U32(table_offset);
            instruction.operands[3] = DecodedOperand::I32(default);
        }

        for (index, instruction) in self.instructions.iter_mut().enumerate() {
            let definition = spec
                .instructions
                .iter()
                .find(|definition| definition.name == instruction.name)
                .ok_or_else(|| {
                    Error::Bytecode(format!(
                        "embedded HBC 96 spec has no {} instruction",
                        instruction.name
                    ))
                })?;
            instruction.offset = offsets[index];
            instruction.opcode = definition.opcode;
            instruction.size = usize::try_from(offsets[index + 1] - offsets[index])
                .expect("instruction size fits usize");
        }
        Ok(())
    }

    fn resolve_exception_handlers(&self) -> Result<Vec<ExceptionHandlerEntry>, Error> {
        let bytecode_end = self
            .instructions
            .last()
            .map(|instruction| instruction.offset + instruction.size as u32)
            .unwrap_or_default();
        let label_offset = |label: usize| -> Result<u32, Error> {
            let instruction = self
                .labels
                .get(label)
                .and_then(|instruction| *instruction)
                .ok_or_else(|| {
                    Error::Bytecode("exception handler has an unresolved label".into())
                })?;
            Ok(self
                .instructions
                .get(instruction)
                .map(|instruction| instruction.offset)
                .unwrap_or(bytecode_end))
        };
        self.exception_handlers
            .iter()
            .map(|handler| {
                Ok(ExceptionHandlerEntry {
                    start: label_offset(handler.start)?,
                    end: label_offset(handler.end)?,
                    target: label_offset(handler.target)?,
                })
            })
            .collect()
    }
}

fn parse_decompiled_dispatcher(
    statement: &swc_core::ecma::ast::WhileStmt,
) -> Option<DecompiledDispatcher<'_>> {
    if !matches!(&*statement.test, Expr::Lit(Lit::Bool(value)) if value.value) {
        return None;
    }
    let Stmt::Block(body) = &*statement.body else {
        return None;
    };
    let [Stmt::Switch(switch)] = body.stmts.as_slice() else {
        return None;
    };
    let Expr::Ident(pc) = &*switch.discriminant else {
        return None;
    };
    let offsets = switch
        .cases
        .iter()
        .map(|case| numeric_dispatcher_offset(case.test.as_deref()?))
        .collect::<Option<Vec<_>>>()?;
    if offsets.first() != Some(&0) {
        return None;
    }
    let target_index = |offset| offsets.iter().position(|candidate| *candidate == offset);
    let mut cases = Vec::with_capacity(switch.cases.len());
    for case in &switch.cases {
        let statements = case.cons.as_slice();
        let (body, terminator) = if matches!(statements.last(), Some(Stmt::Continue(_))) {
            let control = statements.len().checked_sub(2)?;
            if let Some(target) = statements
                .get(control)
                .and_then(|statement| dispatcher_pc_assignment(statement, pc))
            {
                (
                    &statements[..control],
                    DecompiledDispatcherTerminator::Jump(target_index(target)?),
                )
            } else {
                let Stmt::If(branch) = statements.get(control)? else {
                    return None;
                };
                let target = dispatcher_pc_assignment(&branch.cons, pc)?;
                let fallthrough = dispatcher_pc_assignment(branch.alt.as_deref()?, pc)?;
                let (test, negate) = match &*branch.test {
                    Expr::Unary(unary) if unary.op == UnaryOp::Bang => (&*unary.arg, true),
                    test => (test, false),
                };
                (
                    &statements[..control],
                    DecompiledDispatcherTerminator::Branch {
                        test,
                        negate,
                        target: target_index(target)?,
                        fallthrough: target_index(fallthrough)?,
                    },
                )
            }
        } else if matches!(statements.last(), Some(Stmt::Return(_) | Stmt::Throw(_))) {
            (statements, DecompiledDispatcherTerminator::Terminal)
        } else {
            return None;
        };
        cases.push(DecompiledDispatcherCase { body, terminator });
    }
    Some(DecompiledDispatcher { cases })
}

fn dispatcher_pc_assignment(statement: &Stmt, pc: &Ident) -> Option<usize> {
    let Stmt::Expr(statement) = statement else {
        return None;
    };
    let Expr::Assign(assignment) = &*statement.expr else {
        return None;
    };
    if assignment.op != AssignOp::Assign {
        return None;
    }
    let AssignTarget::Simple(SimpleAssignTarget::Ident(target)) = &assignment.left else {
        return None;
    };
    if target.id.sym != pc.sym {
        return None;
    }
    numeric_dispatcher_offset(&assignment.right)
}

fn numeric_dispatcher_offset(expression: &Expr) -> Option<usize> {
    let Expr::Lit(Lit::Num(number)) = expression else {
        return None;
    };
    let value = number.value;
    (value >= 0.0 && value.fract() == 0.0 && value <= u32::MAX as f64).then_some(value as usize)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn coalesce(compiler: &mut Compiler) {
        compiler
            .coalesce_register_moves(&mercury_spec_builtin::load_spec(96).unwrap().bytecode)
            .unwrap();
    }

    fn propagate(compiler: &mut Compiler) {
        compiler
            .propagate_register_copies(&mercury_spec_builtin::load_spec(96).unwrap().bytecode)
            .unwrap();
    }

    fn register(operand: &DecodedOperand) -> u32 {
        match operand {
            DecodedOperand::U8(value) => u32::from(*value),
            DecodedOperand::U16(value) => u32::from(*value),
            DecodedOperand::U32(value) => *value,
            _ => panic!("expected a register operand"),
        }
    }

    #[test]
    fn coalesces_a_single_use_move_into_its_producer() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Ret", vec![reg(2)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 2);
        assert_eq!(register(&compiler.instructions[0].operands[0]), 2);
        assert_eq!(compiler.instructions[1].name, "Ret");
    }

    #[test]
    fn preserves_a_move_when_the_destination_is_live() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(2), DecodedOperand::U8(7)]);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Add", vec![reg(3), reg(2), reg(2)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Ret", vec![reg(2)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 5);
        assert_eq!(register(&compiler.instructions[1].operands[0]), 1);
    }

    #[test]
    fn preserves_a_move_when_the_source_has_another_use() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Ret", vec![reg(1)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 3);
        assert_eq!(compiler.instructions[1].name, "Mov");
    }

    #[test]
    fn does_not_coalesce_across_a_label() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        let label = compiler.new_label();
        compiler.mark_label(label).unwrap();
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Ret", vec![reg(2)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 3);
        assert_eq!(compiler.instructions[1].name, "Mov");
    }

    #[test]
    fn does_not_coalesce_an_outgoing_frame_move() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit_frame_move(1, 1);
        compiler.emit("Ret", vec![reg(0)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 3);
        assert_eq!(compiler.instructions[1].name, "Mov");
    }

    #[test]
    fn remaps_labels_and_pending_positions_after_coalescing() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        let target = compiler.new_label();
        compiler.emit_branch("JmpLong", target, None);
        compiler.mark_label(target).unwrap();
        compiler.emit("Ret", vec![reg(2)]);

        coalesce(&mut compiler);

        assert_eq!(compiler.branches[0].instruction, 1);
        assert_eq!(compiler.branches[0].target, target);
        assert_eq!(compiler.labels[target], Some(2));
        assert_eq!(compiler.instructions.len(), 3);
    }

    #[test]
    fn preserves_a_destination_live_in_an_exception_handler() {
        let mut compiler = Compiler::new(96);
        let start = compiler.new_label();
        let end = compiler.new_label();
        let target = compiler.new_label();
        compiler.mark_label(start).unwrap();
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("GetGlobalObject", vec![reg(3)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.mark_label(end).unwrap();
        compiler.mark_label(target).unwrap();
        compiler.emit("Catch", vec![reg(4)]);
        compiler.emit("Ret", vec![reg(2)]);
        compiler
            .exception_handlers
            .push(PendingExceptionHandler { start, end, target });

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 5);
        assert_eq!(compiler.instructions[2].name, "Mov");
        assert_eq!(register(&compiler.instructions[0].operands[0]), 1);
    }

    #[test]
    fn coalesces_when_exception_handlers_do_not_read_the_destination() {
        let mut compiler = Compiler::new(96);
        let start = compiler.new_label();
        let end = compiler.new_label();
        let target = compiler.new_label();
        compiler.mark_label(start).unwrap();
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("GetGlobalObject", vec![reg(3)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.mark_label(end).unwrap();
        compiler.mark_label(target).unwrap();
        compiler.emit("Catch", vec![reg(4)]);
        compiler.emit("Ret", vec![reg(4)]);
        compiler
            .exception_handlers
            .push(PendingExceptionHandler { start, end, target });

        coalesce(&mut compiler);

        assert_eq!(compiler.instructions.len(), 4);
        assert_eq!(register(&compiler.instructions[0].operands[0]), 2);
        assert_eq!(compiler.instructions[1].name, "GetGlobalObject");
        assert_eq!(compiler.instructions[2].name, "Catch");
    }

    #[test]
    fn forwards_a_copy_with_a_multi_use_source() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Add", vec![reg(3), reg(2), reg(1)]);
        compiler.emit("Ret", vec![reg(3)]);

        propagate(&mut compiler);

        assert_eq!(compiler.instructions.len(), 3);
        assert_eq!(compiler.instructions[1].name, "Add");
        assert_eq!(register(&compiler.instructions[1].operands[1]), 1);
        assert_eq!(register(&compiler.instructions[1].operands[2]), 1);
    }

    #[test]
    fn does_not_forward_across_a_source_redefinition() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(9)]);
        compiler.emit("Ret", vec![reg(2)]);

        propagate(&mut compiler);

        assert_eq!(compiler.instructions.len(), 4);
        assert_eq!(compiler.instructions[1].name, "Mov");
        assert_eq!(register(&compiler.instructions[3].operands[0]), 2);
    }

    #[test]
    fn does_not_forward_a_copy_across_a_label() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        let label = compiler.new_label();
        compiler.mark_label(label).unwrap();
        compiler.emit("Ret", vec![reg(2)]);

        propagate(&mut compiler);

        assert_eq!(compiler.instructions.len(), 3);
        assert_eq!(compiler.instructions[1].name, "Mov");
        assert_eq!(register(&compiler.instructions[2].operands[0]), 2);
    }

    #[test]
    fn forwards_a_chain_of_single_use_copies() {
        let mut compiler = Compiler::new(96);
        compiler.emit("LoadConstUInt8", vec![reg(1), DecodedOperand::U8(42)]);
        compiler.emit("Mov", vec![reg(2), reg(1)]);
        compiler.emit("Mov", vec![reg(3), reg(2)]);
        compiler.emit("Ret", vec![reg(3)]);

        propagate(&mut compiler);

        assert_eq!(compiler.instructions.len(), 2);
        assert_eq!(compiler.instructions[1].name, "Ret");
        assert_eq!(register(&compiler.instructions[1].operands[0]), 1);
    }
}
