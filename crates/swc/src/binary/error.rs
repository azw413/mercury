use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
/// Error returned when parsing a Hermes bytecode container.
pub enum HbcParseError {
    #[error("input too short: expected at least {expected} bytes, got {actual}")]
    InputTooShort { expected: usize, actual: usize },
    #[error("invalid magic: expected 0x{expected:016x}, got 0x{actual:016x}")]
    InvalidMagic { expected: u64, actual: u64 },
    #[error("declared file length {declared} exceeds actual input length {actual}")]
    FileLengthOutOfRange { declared: usize, actual: usize },
    #[error("function header table exceeds input bounds")]
    FunctionHeaderTableOutOfRange,
    #[error("large function header exceeds input bounds")]
    LargeFunctionHeaderOutOfRange,
    #[error("computed section range exceeds input bounds")]
    SectionOutOfRange,
    #[error("spec references unsupported section {section}")]
    UnsupportedSectionInSpec { section: String },
    #[error("spec does not provide a usable entry size for {table}")]
    UnsupportedTableEntryLayout { table: String },
    #[error("function body range exceeds input bounds")]
    FunctionBodyOutOfRange,
    #[error("function info range exceeds input bounds")]
    FunctionInfoOutOfRange,
}
