//! Literal, bigint, object-key, and object-value buffer decoding.
//!
//! These helpers translate container buffer representations into SWC expressions.
//! They are deliberately separate from control-flow and opcode reconstruction.

use super::*;

impl Lower<'_> {
    pub(super) fn literal_values(
        &self,
        f: &RawFunction,
        op: &RawInstruction,
        offset: u32,
        count: u32,
    ) -> Result<Vec<Expr>, Error> {
        self.buffer_values(f, op, &self.container.literal_value_buffer, offset, count)
    }

    pub(super) fn big_int(&self, id: u32) -> Result<String, Error> {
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

    pub(super) fn buffer_values(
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

    pub(super) fn shaped_object_keys(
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

    pub(super) fn shaped_object_entries(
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

    pub(super) fn object_entries(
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
