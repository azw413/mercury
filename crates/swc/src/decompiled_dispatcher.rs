//! Recognition of control-flow dispatchers emitted by Mercury's decompiler.
//!
//! This is intentionally separate from native compilation proper: it recognizes a
//! compiler-generated artifact and exposes only the structured control-flow facts
//! needed to recompile that artifact without an interpreter loop.

use swc_core::ecma::ast::{
    AssignOp, AssignTarget, Expr, Ident, Lit, SimpleAssignTarget, Stmt, UnaryOp,
};

pub(crate) struct DecompiledDispatcher<'a> {
    pub(crate) cases: Vec<DecompiledDispatcherCase<'a>>,
}

pub(crate) struct DecompiledDispatcherCase<'a> {
    pub(crate) body: &'a [Stmt],
    pub(crate) terminator: DecompiledDispatcherTerminator<'a>,
}

pub(crate) enum DecompiledDispatcherTerminator<'a> {
    Jump(usize),
    Branch {
        test: &'a Expr,
        negate: bool,
        target: usize,
        fallthrough: usize,
    },
    Terminal,
}

pub(crate) fn parse_decompiled_dispatcher(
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
