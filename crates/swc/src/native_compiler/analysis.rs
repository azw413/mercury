//! Source scope and declaration analysis.
//!
//! These helpers calculate lexical and var bindings, nested closure capture
//! inputs, directive prologues, and declaration metadata before instruction
//! selection. They inspect syntax only; they do not emit bytecode.

use super::*;

pub(super) fn collect_var_declarations(
    statements: &[Stmt],
    names: &mut Vec<String>,
) -> Result<(), Error> {
    for statement in statements {
        collect_statement_var_declarations(statement, names)?;
    }
    Ok(())
}

pub(super) fn top_level_function_declarations(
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

pub(super) fn statements_contain_arrow(statements: &[Stmt]) -> bool {
    let mut finder = ArrowFinder::default();
    statements.visit_with(&mut finder);
    finder.found
}

pub(super) fn pending_body_contains_arrow(body: &PendingFunctionBody) -> bool {
    let mut finder = ArrowFinder::default();
    match body {
        PendingFunctionBody::Block(block) => block.visit_with(&mut finder),
        PendingFunctionBody::Expression(expression) => expression.visit_with(&mut finder),
    }
    finder.found
}

pub(super) fn patterns_contain_arrow(patterns: &[Pat]) -> bool {
    let mut finder = ArrowFinder::default();
    patterns.visit_with(&mut finder);
    finder.found
}

pub(super) fn pattern_binds(pattern: &Pat, expected: &str) -> bool {
    let mut bindings = Vec::new();
    collect_pattern_bindings(pattern, BindingKind::Var, &mut bindings).is_ok()
        && bindings.iter().any(|(name, _)| name == expected)
}

pub(super) fn direct_lexical_bindings(
    statements: &[Stmt],
) -> Result<Vec<(String, BindingKind)>, Error> {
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

pub(super) fn declaration_bindings(
    declaration: &VarDecl,
) -> Result<Vec<(String, BindingKind)>, Error> {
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

pub(super) fn collect_pattern_bindings(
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

pub(super) fn add_binding(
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

pub(super) fn collect_statement_var_declarations(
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

pub(super) fn collect_declaration_names(
    declaration: &VarDecl,
    names: &mut Vec<String>,
) -> Result<(), Error> {
    for declarator in &declaration.decls {
        let mut bindings = Vec::new();
        collect_pattern_bindings(&declarator.name, BindingKind::Var, &mut bindings)?;
        names.extend(bindings.into_iter().map(|(name, _)| name));
    }
    Ok(())
}

pub(super) fn directive_prologue(statements: &[Stmt]) -> (usize, bool) {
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
