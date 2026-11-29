//! Compile-time diagnostics and runtime errors.

use std::fmt;

/// A position in the script. Line and column are 1-based; the column
/// counts Unicode scalar values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub(crate) struct Pos {
    pub line: u32,
    pub column: u32,
}

impl Pos {
    pub const START: Pos = Pos { line: 1, column: 1 };
}

/// Line and column are 1-based; column counts Unicode scalar values.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Diagnostic {
    pub line: u32,
    pub column: u32,
    pub code: Code,
    pub message: String,
}

impl Diagnostic {
    pub(crate) fn new(pos: Pos, code: Code, message: impl Into<String>) -> Diagnostic {
        Diagnostic {
            line: pos.line,
            column: pos.column,
            code,
            message: message.into(),
        }
    }

    /// True for the warning codes (the script still compiles).
    pub fn is_warning(&self) -> bool {
        self.code.is_warning()
    }
}

/// `line <L>, column <C>: <message>`, the form ManageSieve and JMAP show
/// (docs/sieve.md 4.1).
impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

/// What a diagnostic is about. [`Code::as_str`] is the stable snake-case
/// code of docs/sieve.md 5.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    Syntax,
    UnterminatedString,
    UnterminatedComment,
    BadEncodedCharacter,
    UnknownCommand,
    UnknownTest,
    UnknownTag,
    UnknownComparator,
    /// Used an extension without `require`.
    MissingRequire,
    /// `require` of something not in Extensions.
    UnsupportedExtension,
    /// Wrong count, type or combination of arguments.
    BadArgument,
    /// `require` after other commands, `elsif` without `if`.
    MisplacedCommand,
    /// `:days` with `:seconds`, `:mailboxid` with `:specialuse`.
    IncompatibleArguments,
    TooLarge,
    TooDeep,
    TooManyNodes,
    TooManyVariables,
    /// An action a run on stored mail cannot do ([`crate::compile_run`]).
    NotAllowedInRun,
    // Warnings only:
    RedirectLimit,
    VacationClamped,
    UnknownMailbox,
}

impl Code {
    /// The snake-case code (docs/sieve.md 5.6).
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Syntax => "syntax",
            Code::UnterminatedString => "unterminated_string",
            Code::UnterminatedComment => "unterminated_comment",
            Code::BadEncodedCharacter => "bad_encoded_character",
            Code::UnknownCommand => "unknown_command",
            Code::UnknownTest => "unknown_test",
            Code::UnknownTag => "unknown_tag",
            Code::UnknownComparator => "unknown_comparator",
            Code::MissingRequire => "missing_require",
            Code::UnsupportedExtension => "unsupported_extension",
            Code::BadArgument => "bad_argument",
            Code::MisplacedCommand => "misplaced_command",
            Code::IncompatibleArguments => "incompatible_arguments",
            Code::TooLarge => "too_large",
            Code::TooDeep => "too_deep",
            Code::TooManyNodes => "too_many_nodes",
            Code::TooManyVariables => "too_many_variables",
            Code::NotAllowedInRun => "not_allowed_in_run",
            Code::RedirectLimit => "redirect_limit",
            Code::VacationClamped => "vacation_clamped",
            Code::UnknownMailbox => "unknown_mailbox",
        }
    }

    /// True for `RedirectLimit`, `VacationClamped` and `UnknownMailbox`.
    pub fn is_warning(self) -> bool {
        matches!(
            self,
            Code::RedirectLimit | Code::VacationClamped | Code::UnknownMailbox
        )
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error while running a script. Runtime errors are atomic: the
/// outcome then has no actions and only the implicit keep.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RuntimeError {
    pub line: u32,
    pub column: u32,
    pub code: RuntimeCode,
    pub message: String,
}

impl RuntimeError {
    pub(crate) fn new(pos: Pos, code: RuntimeCode, message: impl Into<String>) -> RuntimeError {
        RuntimeError {
            line: pos.line,
            column: pos.column,
            code,
            message: message.into(),
        }
    }
}

/// `line <L>, column <C>: <message>`, as stored in `last_error`.
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuntimeCode {
    Budget,
    TooManyActions,
    IncompatibleActions,
    BadAddress,
    BadMailboxName,
    DuplicateVacation,
    /// Set by rp-mail.
    Loop,
}

impl RuntimeCode {
    /// A stable snake-case code for logs and traces.
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeCode::Budget => "budget",
            RuntimeCode::TooManyActions => "too_many_actions",
            RuntimeCode::IncompatibleActions => "incompatible_actions",
            RuntimeCode::BadAddress => "bad_address",
            RuntimeCode::BadMailboxName => "bad_mailbox_name",
            RuntimeCode::DuplicateVacation => "duplicate_vacation",
            RuntimeCode::Loop => "loop",
        }
    }
}

impl fmt::Display for RuntimeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
