//! Literal-buffer key normalization and serialization.
//!
//! HBC literal buffers have representation constraints distinct from JavaScript
//! source syntax. This module owns canonical array-index keys, duplicate-key
//! identity, conversion of source literals, and the compact serialized literal
//! representation used by object buffers.

use super::*;

pub(super) enum BufferedLiteral {
    Null,
    Undefined,
    Bool(bool),
    Number(f64),
    String(HbcString),
}

pub(super) fn buffered_property_name(name: &PropName) -> Option<BufferedLiteral> {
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
pub(super) fn normalize_buffered_key(key: BufferedLiteral) -> Option<BufferedLiteral> {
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
pub(super) fn array_index(value: f64) -> Option<u32> {
    if value == 0.0 || (value.fract() == 0.0 && value > 0.0 && value < 4294967295.0) {
        Some(value as u32)
    } else {
        None
    }
}

/// The canonical array index a string names, if any: decimal digits only,
/// no leading zeros, and less than `2^32 - 1`.
pub(super) fn string_array_index(text: &HbcString) -> Option<u32> {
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
pub(super) enum BufferedKey {
    Index(u32),
    String(Vec<u16>),
}

pub(super) fn buffered_key(key: &BufferedLiteral) -> BufferedKey {
    match key {
        BufferedLiteral::Number(index) => BufferedKey::Index(*index as u32),
        BufferedLiteral::String(HbcString::Utf8(text)) => {
            BufferedKey::String(text.encode_utf16().collect())
        }
        BufferedLiteral::String(HbcString::Utf16(units)) => BufferedKey::String(units.clone()),
        _ => unreachable!("non-key literal in an object key buffer"),
    }
}

pub(super) fn buffered_expression(expression: &Expr) -> Option<BufferedLiteral> {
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

pub(super) fn encode_buffered_literal(buffer: &mut Vec<u8>, value: LiteralValue) {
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
