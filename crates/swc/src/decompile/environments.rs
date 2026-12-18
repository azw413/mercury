//! Environment, closure, class, and object-model opcode lowering.
//!
//! This family reconstructs Hermes environment arrays, closure/class creation,
//! global-object access, prototype lookup, and related runtime object-model
//! operations. Factory-template expansion itself lives in `closures.rs`.

use super::*;

impl Lower<'_> {
    pub(super) fn environment_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "CreateEnvironment"
                | "CreateInnerEnvironment"
                | "CreateFunctionEnvironment"
                | "CreateTopLevelEnvironment"
                | "CreateBaseClass"
                | "CreateBaseClassLongIndex"
                | "CreateDerivedClass"
                | "CreateDerivedClassLongIndex"
                | "CreateClosure"
                | "CreateClosureLongIndex"
                | "CreateGeneratorClosure"
                | "CreateGeneratorClosureLongIndex"
                | "CreateAsyncClosure"
                | "CreateAsyncClosureLongIndex"
                | "GetEnvironment"
                | "GetParentEnvironment"
                | "LoadFromEnvironment"
                | "LoadFromEnvironmentL"
                | "StoreToEnvironment"
                | "StoreToEnvironmentL"
                | "StoreNPToEnvironment"
                | "StoreNPToEnvironmentL"
                | "GetGlobalObject"
                | "TypeOfIs"
                | "ToPropertyKey"
                | "GetClosureEnvironment"
                | "GetNewTarget"
                | "LoadParentNoTraps"
                | "TypedLoadParent"
        ) {
            return None;
        }
        Some(self.lower_environment_instruction(f, op))
    }

    fn lower_environment_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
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
            _ => unreachable!("environment opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
