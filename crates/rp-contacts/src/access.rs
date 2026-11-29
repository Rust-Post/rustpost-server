//! Permissions (docs/contacts.md 3.4): one function decides, and every
//! operation calls it.

use crate::{Access, ContactsError, Result};

/// What an operation wants to do with an address book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// See the book, list and read its cards, expand its groups.
    Read,
    /// Create, change, move (within the owner) or delete cards.
    WriteCards,
    /// Name and order: the owner's own values or the sharee's copy.
    ChangeOwnView,
    /// Description; delete; share; make default.
    ManageBook,
    /// Set the me card (own books only).
    SetMeCard,
}

/// The decision. `None` is someone the book was not shared with: they get
/// "not found", so ids and slugs do not leak.
pub fn check(access: Option<Access>, operation: Operation) -> Result<()> {
    let Some(access) = access else {
        return Err(ContactsError::NotFound);
    };
    match (access, operation) {
        (Access::Owner, _) => Ok(()),
        (_, Operation::Read | Operation::ChangeOwnView) => Ok(()),
        (Access::Write, Operation::WriteCards) => Ok(()),
        (Access::Read, Operation::WriteCards) => Err(ContactsError::Forbidden),
        (_, Operation::ManageBook | Operation::SetMeCard) => Err(ContactsError::Forbidden),
    }
}
