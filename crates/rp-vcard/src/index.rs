//! What the store indexes about a card (docs/contacts.md 2.7, 2.9).

use crate::{Card, Kind, NameKind, Tokens, sort_keys};

/// Extracted columns, tokens, addresses and members of a card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardIndex {
    pub uid: Option<String>,
    pub kind: Kind,
    /// `FN`, or a name built from `N`, `ORG` or the first address.
    pub display_name: String,
    pub sort_given: String,
    pub sort_surname: String,
    /// The first `ORG` component.
    pub organization: Option<String>,
    /// Every address, lowercase, without repeats; the preferred one first,
    /// then in card order.
    pub emails: Vec<String>,
    pub tokens: Vec<String>,
    /// Member values as written.
    pub members: Vec<String>,
    pub has_photo: bool,
    pub has_key: bool,
}

/// Languages whose names are written family name first.
const FAMILY_FIRST: [&str; 5] = ["hu", "ja", "ko", "zh", "vi"];

impl Card {
    /// The index of the card. Compute it before binaries are extracted.
    pub fn index(&self) -> CardIndex {
        let name = self.name();
        let kind = self.kind();
        let org = self.organization();
        let mut entries = self.emails();
        // Stable: preferred first, then card order.
        entries.sort_by_key(|e| e.pref.unwrap_or(u32::MAX));
        let mut emails: Vec<String> = Vec::new();
        for e in &entries {
            let a = e.address.trim().to_lowercase();
            if !a.is_empty() && !emails.contains(&a) {
                emails.push(a);
            }
        }
        let given = name.of(NameKind::Given).join(" ");
        let surname = name.of(NameKind::Surname).join(" ");
        let family_first = self.prop("N").is_some_and(|n| {
            n.param("LANGUAGE").is_some_and(|l| {
                let l = l.to_ascii_lowercase();
                FAMILY_FIRST
                    .iter()
                    .any(|f| l == *f || l.starts_with(&format!("{f}-")))
            })
        });
        let built = if family_first {
            [surname.as_str(), given.as_str()]
                .iter()
                .filter(|s| !s.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            name.built()
        };
        let display_name = name
            .full
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| (!built.is_empty()).then_some(built))
            .or_else(|| {
                org.as_ref()
                    .map(|o| o.name.clone())
                    .filter(|n| !n.is_empty())
            })
            .or_else(|| emails.first().cloned())
            .unwrap_or_default();
        let (sort_given, sort_surname) = match kind {
            Kind::Individual => sort_keys(Some(&given), Some(&surname), &display_name),
            _ => sort_keys(None, None, &display_name),
        };
        let mut tokens = Tokens::new();
        tokens.display_name(&display_name);
        for c in &name.components {
            let starts = matches!(c.kind, NameKind::Given | NameKind::Surname);
            tokens.words(&c.value, starts);
        }
        if let Some(n) = self.nickname() {
            tokens.words(&n, false);
        }
        if let Some(o) = &org {
            tokens.words(&o.name, false);
            for u in &o.units {
                tokens.words(u, false);
            }
        }
        for e in &emails {
            tokens.email(e);
        }
        for p in self.phones() {
            tokens.phone(&p.number);
        }
        CardIndex {
            uid: self.uid().map(str::to_owned),
            kind,
            display_name,
            sort_given,
            sort_surname,
            organization: org.map(|o| o.name).filter(|n| !n.is_empty()),
            emails,
            tokens: tokens.finish(),
            members: self.members(),
            has_photo: self.prop("PHOTO").is_some(),
            has_key: self.prop("KEY").is_some(),
        }
    }
}
