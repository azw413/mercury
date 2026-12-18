use std::ops::Range;

use crate::binary::error::HbcParseError;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Run-length encoded entry in the Hermes string-kind table.
pub struct StringKindEntry {
    pub raw: u32,
    pub kind: StringKind,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Kind of string stored in the module-level string table.
pub enum StringKind {
    String,
    Identifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Compact string-table entry used for short offsets and lengths.
pub struct SmallStringTableEntry {
    pub raw: u32,
    pub is_utf16: bool,
    pub offset: u32,
    pub length: u32,
    pub is_overflowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Overflow string-table entry used when the compact form cannot encode a string.
pub struct OverflowStringTableEntry {
    pub offset: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Generic pair-table entry used by CJS and function-source tables.
pub struct PairTableEntry {
    pub first: u32,
    pub second: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// HBC 98 object-shape entry referencing a key sequence in the object key buffer.
pub struct ShapeTableEntry {
    pub key_buffer_offset: u32,
    pub num_props: u32,
}

pub(crate) fn parse_string_kind_entries(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<StringKindEntry>, HbcParseError> {
    let raw_entries = parse_u32_array(bytes, range)?;
    Ok(raw_entries
        .into_iter()
        .map(|raw| StringKindEntry {
            raw,
            kind: if (raw >> 31) == 0 {
                StringKind::String
            } else {
                StringKind::Identifier
            },
            count: raw & 0x7fff_ffff,
        })
        .collect())
}

pub(crate) fn parse_small_string_table_entries(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<SmallStringTableEntry>, HbcParseError> {
    let raw_entries = parse_u32_array(bytes, range)?;
    Ok(raw_entries
        .into_iter()
        .map(|raw| {
            let length = (raw >> 24) & 0xff;
            SmallStringTableEntry {
                raw,
                is_utf16: (raw & 0x1) != 0,
                offset: (raw >> 1) & 0x7f_ff_ff,
                length,
                is_overflowed: length == 0xff,
            }
        })
        .collect())
}

pub(crate) fn parse_overflow_string_table_entries(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<OverflowStringTableEntry>, HbcParseError> {
    let entries_bytes = section_bytes(bytes, range, 8)?;
    let (raw_entries, _) = entries_bytes.as_chunks::<8>();
    let mut entries = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        entries.push(OverflowStringTableEntry {
            offset: u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
            length: u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
        });
    }
    Ok(entries)
}

pub(crate) fn parse_u32_array(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<u32>, HbcParseError> {
    let entries_bytes = section_bytes(bytes, range, 4)?;
    let (raw_entries, _) = entries_bytes.as_chunks::<4>();
    let mut values = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        values.push(u32::from_le_bytes(*entry));
    }
    Ok(values)
}

pub(crate) fn parse_pair_table_entries(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<PairTableEntry>, HbcParseError> {
    let entries_bytes = section_bytes(bytes, range, 8)?;
    let (raw_entries, _) = entries_bytes.as_chunks::<8>();
    let mut entries = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        entries.push(PairTableEntry {
            first: u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
            second: u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
        });
    }
    Ok(entries)
}

fn section_bytes(
    bytes: &[u8],
    range: Range<usize>,
    entry_size: usize,
) -> Result<&[u8], HbcParseError> {
    let len = range
        .end
        .checked_sub(range.start)
        .ok_or(HbcParseError::SectionOutOfRange)?;
    if range.end > bytes.len() || !len.is_multiple_of(entry_size) {
        return Err(HbcParseError::SectionOutOfRange);
    }
    bytes.get(range).ok_or(HbcParseError::SectionOutOfRange)
}

pub(crate) fn parse_shape_table_entries(
    bytes: &[u8],
    range: Range<usize>,
) -> Result<Vec<ShapeTableEntry>, HbcParseError> {
    Ok(parse_pair_table_entries(bytes, range)?
        .into_iter()
        .map(|entry| ShapeTableEntry {
            key_buffer_offset: entry.first,
            num_props: entry.second,
        })
        .collect())
}

/// Serializes string-kind run entries.
pub fn write_string_kind_entries(entries: &[StringKindEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 4);
    for entry in entries {
        bytes.extend_from_slice(&entry.raw.to_le_bytes());
    }
    bytes
}

/// Serializes compact string-table entries.
pub fn write_small_string_table_entries(entries: &[SmallStringTableEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 4);
    for entry in entries {
        bytes.extend_from_slice(&entry.raw.to_le_bytes());
    }
    bytes
}

/// Serializes overflow string-table entries.
pub fn write_overflow_string_table_entries(entries: &[OverflowStringTableEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 8);
    for entry in entries {
        bytes.extend_from_slice(&entry.offset.to_le_bytes());
        bytes.extend_from_slice(&entry.length.to_le_bytes());
    }
    bytes
}

/// Serializes a generic pair table.
pub fn write_pair_table_entries(entries: &[PairTableEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 8);
    for entry in entries {
        bytes.extend_from_slice(&entry.first.to_le_bytes());
        bytes.extend_from_slice(&entry.second.to_le_bytes());
    }
    bytes
}

/// Serializes an HBC 98 object-shape table.
pub fn write_shape_table_entries(entries: &[ShapeTableEntry]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(entries.len() * 8);
    for entry in entries {
        bytes.extend_from_slice(&entry.key_buffer_offset.to_le_bytes());
        bytes.extend_from_slice(&entry.num_props.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_string_kind_entries_bytes() {
        let entries = vec![
            StringKindEntry {
                raw: 17,
                kind: StringKind::String,
                count: 17,
            },
            StringKindEntry {
                raw: 0x8000_0003,
                kind: StringKind::Identifier,
                count: 3,
            },
        ];
        let bytes = write_string_kind_entries(&entries);
        let reparsed = parse_string_kind_entries(&bytes, 0..bytes.len()).expect("parses");
        assert_eq!(reparsed, entries);
        assert_eq!(write_string_kind_entries(&reparsed), bytes);
    }

    #[test]
    fn roundtrips_small_string_table_entries_bytes() {
        let entries = vec![
            SmallStringTableEntry {
                raw: 0x0302_0001,
                is_utf16: true,
                offset: (0x0302_0001 >> 1) & 0x7f_ff_ff,
                length: (0x0302_0001 >> 24) & 0xff,
                is_overflowed: false,
            },
            SmallStringTableEntry {
                raw: 0xff00_0000,
                is_utf16: false,
                offset: 0,
                length: 0xff,
                is_overflowed: true,
            },
        ];
        let bytes = write_small_string_table_entries(&entries);
        let reparsed = parse_small_string_table_entries(&bytes, 0..bytes.len()).expect("parses");
        assert_eq!(reparsed, entries);
        assert_eq!(write_small_string_table_entries(&reparsed), bytes);
    }

    #[test]
    fn roundtrips_overflow_string_table_entries_bytes() {
        let entries = vec![
            OverflowStringTableEntry {
                offset: 123,
                length: 456,
            },
            OverflowStringTableEntry {
                offset: 789,
                length: 321,
            },
        ];
        let bytes = write_overflow_string_table_entries(&entries);
        let reparsed = parse_overflow_string_table_entries(&bytes, 0..bytes.len()).expect("parses");
        assert_eq!(reparsed, entries);
        assert_eq!(write_overflow_string_table_entries(&reparsed), bytes);
    }

    #[test]
    fn roundtrips_pair_table_entries_bytes() {
        let entries = vec![
            PairTableEntry {
                first: 3,
                second: 0,
            },
            PairTableEntry {
                first: 5,
                second: 99,
            },
        ];
        let bytes = write_pair_table_entries(&entries);
        let reparsed = parse_pair_table_entries(&bytes, 0..bytes.len()).expect("parses");
        assert_eq!(reparsed, entries);
        assert_eq!(write_pair_table_entries(&reparsed), bytes);
    }

    #[test]
    fn rejects_malformed_table_ranges_without_panicking() {
        assert!(matches!(
            parse_u32_array(&[0; 7], 0..7),
            Err(HbcParseError::SectionOutOfRange)
        ));
        assert!(matches!(
            parse_pair_table_entries(&[0; 9], 0..9),
            Err(HbcParseError::SectionOutOfRange)
        ));
        assert!(matches!(
            parse_overflow_string_table_entries(&[0; 8], 1..9),
            Err(HbcParseError::SectionOutOfRange)
        ));
        assert!(matches!(
            {
                let start = 4usize;
                let end = 0usize;
                parse_u32_array(&[0; 4], start..end)
            },
            Err(HbcParseError::SectionOutOfRange)
        ));
    }

    #[test]
    fn roundtrips_shape_table_entries_bytes() {
        let entries = vec![
            ShapeTableEntry {
                key_buffer_offset: 16,
                num_props: 3,
            },
            ShapeTableEntry {
                key_buffer_offset: 128,
                num_props: 7,
            },
        ];
        let bytes = write_shape_table_entries(&entries);
        let reparsed = parse_shape_table_entries(&bytes, 0..bytes.len()).expect("parses");
        assert_eq!(reparsed, entries);
        assert_eq!(write_shape_table_entries(&reparsed), bytes);
    }
}
