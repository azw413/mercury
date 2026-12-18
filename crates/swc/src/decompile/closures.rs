//! Closure-factory dependency analysis and expansion.
//!
//! Mercury normally emits closures at their creation sites. Resumable functions,
//! environment-sensitive closures, and recursive cycles still require factory
//! templates; this module owns the graph analysis and AST expansion for those
//! factories without involving opcode lowering.

use swc_core::ecma::{
    ast::{ArrowExpr, Callee, Expr, FnExpr, Lit, MemberProp, Stmt},
    visit::{VisitMut, VisitMutWith},
};

pub(super) fn mark_closure_cycles(dependencies: &[Vec<usize>], inlineable: &mut [bool]) {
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

pub(super) struct FunctionExpander<'a> {
    templates: &'a [Box<Expr>],
    inlineable: &'a [bool],
}

impl<'a> FunctionExpander<'a> {
    pub(super) fn new(templates: &'a [Box<Expr>], inlineable: &'a [bool]) -> Self {
        Self {
            templates,
            inlineable,
        }
    }

    pub(super) fn expand(&mut self, index: usize, environment: Box<Expr>) -> Box<Expr> {
        let mut expanded = self.templates[index].clone();
        expanded.visit_mut_with(&mut EnvironmentSubstitutor {
            environment: &environment,
            function_depth: 0,
        });
        self.expand_expr(&mut expanded);
        expanded
    }

    pub(super) fn expand_expr(&mut self, expression: &mut Expr) {
        expression.visit_mut_with(&mut ClosureInlineVisitor { expander: self });
    }

    pub(super) fn expand_statements(&mut self, statements: &mut [Stmt]) {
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
