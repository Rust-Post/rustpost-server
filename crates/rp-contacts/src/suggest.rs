//! Ranked recipient suggestions (docs/contacts.md 3.4). Package B's: this
//! is the stub package A ships, which finds nothing.

use crate::{AccountId, Actor, CardId, Contacts, OrgId, Result};

/// Where a suggestion comes from, after the merge of section 3.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuggestionSource {
    Personal,
    Shared,
    Directory,
    Recent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub name: Option<String>,
    /// `None` for a group.
    pub email: Option<String>,
    pub source: SuggestionSource,
    /// The card it came from (own or shared book).
    pub card: Option<(AccountId, CardId)>,
    /// The directory entry it came from.
    pub entry: Option<(OrgId, i64)>,
    pub is_group: bool,
    pub member_count: Option<u32>,
    pub score: i64,
}

impl Contacts {
    /// Ranked suggestions across every source (section 3.4).
    pub async fn suggest(
        &self,
        actor: &Actor<'_>,
        text: &str,
        limit: usize,
    ) -> Result<Vec<Suggestion>> {
        let _ = (actor, text, limit);
        Ok(Vec::new())
    }
}
