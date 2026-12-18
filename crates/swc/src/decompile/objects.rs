//! Array, object-literal, own-property, and private-name opcode lowering.
//!
//! This family translates HBC literal buffers, shape metadata, dense arrays, and
//! object definition operations into JavaScript object and array reconstruction.

use super::*;

impl Lower<'_> {
    pub(super) fn object_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Option<Result<Vec<Stmt>, Error>> {
        if !matches!(
            op.name.as_str(),
            "NewArray"
                | "NewFastArray"
                | "FastArrayLength"
                | "NewArrayWithBuffer"
                | "NewArrayWithBufferLong"
                | "NewObjectWithBuffer"
                | "NewObjectWithBufferLong"
                | "NewObjectWithBufferAndParent"
                | "NewObjectWithParent"
                | "GetOwnBySlotIdx"
                | "GetOwnBySlotIdxLong"
                | "PutOwnBySlotIdx"
                | "PutOwnBySlotIdxLong"
                | "PutOwnByIndex"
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
                | "DefineOwnById"
                | "DefineOwnByIdLong"
                | "PutOwnByVal"
                | "DefineOwnByVal"
                | "AddOwnPrivateBySym"
                | "PutOwnGetterSetterByVal"
                | "DefineOwnGetterSetterByVal"
                | "CreatePrivateName"
                | "NewObject"
                | "CacheNewObject"
        ) {
            return None;
        }
        Some(self.lower_object_instruction(f, op))
    }

    fn lower_object_instruction(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
    ) -> Result<Vec<Stmt>, Error> {
        let r = |i| register(f, op, i);
        let value = match op.name.as_str() {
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
            _ => unreachable!("object opcode predicate and lowering diverged"),
        };
        Ok(vec![b::assign(r(0)?, value)])
    }
}
