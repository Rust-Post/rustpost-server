//! Recipient suggestions (docs/contacts.md section 3.4): candidates from
//! four sources, scored, merged by address and ranked.

use super::{
    Actor, CardFilter, CardQuery, CardSort, Contacts, Filter, Query, Result, SortBy, View,
};
use rp_core::{AccountId, OrgId, normalize_address};
use rp_vcard::Kind;
use std::collections::HashMap;

/// At most this many candidates come from each source.
pub const PER_SOURCE: usize = 20;
const RECENT_WINDOW: i64 = 30 * 86_400;

/// Where a suggestion came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuggestionSource {
    Personal,
    Shared,
    Directory,
    Recent,
}

impl SuggestionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
            Self::Directory => "directory",
            Self::Recent => "recent",
        }
    }

    /// The `source` term of the score.
    pub fn weight(self) -> i64 {
        match self {
            Self::Personal => 40,
            Self::Recent => 30,
            Self::Shared => 20,
            Self::Directory => 10,
        }
    }
}

/// The object a suggestion stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuggestionRef {
    Card { owner: AccountId, id: i64 },
    Directory { org: OrgId, entry: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub name: Option<String>,
    /// `None` for a group.
    pub email: Option<String>,
    pub source: SuggestionSource,
    pub contact: Option<SuggestionRef>,
    pub is_group: bool,
    pub member_count: Option<u32>,
    pub score: i64,
}

/// One candidate before scoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub name: Option<String>,
    pub email: Option<String>,
    pub source: SuggestionSource,
    pub contact: Option<SuggestionRef>,
    pub is_group: bool,
    pub member_count: Option<u32>,
}

/// How often and how lately the account wrote to an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub send_count: i64,
    pub last_sent_at: i64,
}

fn words(folded: &str) -> Vec<&str> {
    folded
        .split(|c: char| c.is_whitespace() || matches!(c, '-' | '\'' | '.' | ','))
        .filter(|w| !w.is_empty())
        .collect()
}

fn address_pieces(address: &str) -> Vec<&str> {
    address
        .split(['@', '.', '_', '-', '+'])
        .filter(|w| !w.is_empty())
        .collect()
}

/// The `match` term: 4 the text is the whole address; 3 the address, or
/// the name's first word, starts with it; 2 another word of the name or a
/// piece of the address does; 1 the search matched elsewhere (organization,
/// nickname, phone). Every query word must match for 3 and 2.
pub fn match_level(text: &str, name: Option<&str>, email: Option<&str>) -> i64 {
    let query = rp_vcard::fold(text.trim());
    let query_words = words(&query);
    let Some(first) = query_words.first() else {
        return 0;
    };
    let name = name.map(rp_vcard::fold).unwrap_or_default();
    let name_words = words(&name);
    let address = email.map(normalize_address).unwrap_or_default();
    if !address.is_empty() && address == query {
        return 4;
    }
    let all_in = |pool: &[&str]| {
        query_words
            .iter()
            .all(|q| pool.iter().any(|w| w.starts_with(q)))
    };
    if !address.is_empty() && address.starts_with(&query) {
        return 3;
    }
    if name_words.first().is_some_and(|w| w.starts_with(first)) && all_in(&name_words) {
        return 3;
    }
    let mut pool = name_words.clone();
    pool.extend(address_pieces(&address));
    if all_in(&pool) {
        return 2;
    }
    1
}

/// The score of section 3.4.
pub fn score(text: &str, candidate: &Candidate, usage: Option<Usage>, now: i64) -> i64 {
    // Groups are matched on their name only.
    let email = if candidate.is_group {
        None
    } else {
        candidate.email.as_deref()
    };
    let mut score =
        100 * match_level(text, candidate.name.as_deref(), email) + candidate.source.weight();
    if let Some(usage) = usage {
        score += usage.send_count.clamp(0, 20);
        if now - usage.last_sent_at <= RECENT_WINDOW {
            score += 10;
        }
    }
    score
}

/// Scores, merges candidates with the same address (the best score wins;
/// the name is the first non-empty one among own card, shared card,
/// directory and recent), and ranks: score, individuals before groups, name,
/// address.
pub fn rank(
    text: &str,
    candidates: Vec<Candidate>,
    usage: &HashMap<String, Usage>,
    now: i64,
    limit: usize,
) -> Vec<Suggestion> {
    let mut merged: Vec<(Suggestion, Vec<(SuggestionSource, String)>)> = Vec::new();
    for candidate in candidates {
        let address = candidate.email.as_deref().map(normalize_address);
        let used = address.as_ref().and_then(|a| usage.get(a)).copied();
        let scored = Suggestion {
            score: score(text, &candidate, used, now),
            name: candidate.name.clone().filter(|n| !n.trim().is_empty()),
            email: address.clone(),
            source: candidate.source,
            contact: candidate.contact,
            is_group: candidate.is_group,
            member_count: candidate.member_count,
        };
        let names: Vec<(SuggestionSource, String)> = scored
            .name
            .clone()
            .map(|n| (candidate.source, n))
            .into_iter()
            .collect();
        let same = merged.iter_mut().find(|(s, _)| match (&address, &s.email) {
            (Some(a), Some(b)) => !candidate.is_group && !s.is_group && a == b,
            _ => candidate.is_group && s.is_group && s.contact == candidate.contact,
        });
        match same {
            Some((best, all_names)) => {
                all_names.extend(names);
                if scored.score > best.score {
                    *best = scored;
                }
            }
            None => merged.push((scored, names)),
        }
    }
    let mut out: Vec<Suggestion> = merged
        .into_iter()
        .map(|(mut s, mut names)| {
            names.sort_by_key(|(source, _)| *source);
            s.name = names.into_iter().map(|(_, n)| n).next();
            s
        })
        .collect();
    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.is_group.cmp(&b.is_group))
            .then_with(|| {
                let fold = |s: &Suggestion| s.name.as_deref().map(rp_vcard::fold);
                (fold(a).is_none(), fold(a)).cmp(&(fold(b).is_none(), fold(b)))
            })
            .then_with(|| a.email.cmp(&b.email))
    });
    out.truncate(limit);
    out
}

impl Contacts {
    /// Ranked suggestions across every source (section 3.4).
    pub async fn suggest(
        &self,
        actor: &Actor<'_>,
        text: &str,
        limit: usize,
    ) -> Result<Vec<Suggestion>> {
        if rp_vcard::tokens(&[text]).is_empty() {
            return Ok(Vec::new());
        }
        let me = actor.account.id;
        let mut candidates = Vec::new();
        // Own books, then subscribed shared ones.
        let books = self.books(actor).await?;
        let mut owners: Vec<AccountId> = vec![me];
        for b in &books {
            if b.owner != me && b.is_subscribed && !owners.contains(&b.owner) {
                owners.push(b.owner);
            }
        }
        for owner in owners {
            let source = if owner == me {
                SuggestionSource::Personal
            } else {
                SuggestionSource::Shared
            };
            let in_books: Vec<CardFilter> = books
                .iter()
                .filter(|b| b.owner == owner && (owner == me || b.is_subscribed))
                .map(|b| CardFilter::InBook(b.id))
                .collect();
            let page = self
                .query(
                    actor,
                    owner,
                    &CardQuery {
                        filter: CardFilter::And(vec![
                            CardFilter::Or(in_books),
                            CardFilter::Text(text.to_owned()),
                        ]),
                        sort: CardSort::Given,
                        ascending: true,
                        position: 0,
                        limit: PER_SOURCE,
                    },
                )
                .await?;
            for id in page.ids {
                let stored = self.card(actor, owner, id).await?;
                let contact = Some(SuggestionRef::Card { owner, id });
                let name = Some(stored.meta.display_name.clone());
                if stored.card.kind() == Kind::Group {
                    candidates.push(Candidate {
                        name,
                        email: None,
                        source,
                        contact,
                        is_group: true,
                        member_count: Some(stored.card.members().len() as u32),
                    });
                    continue;
                }
                for email in stored.card.emails() {
                    candidates.push(Candidate {
                        name: name.clone(),
                        email: Some(email.address),
                        source,
                        contact,
                        is_group: false,
                        member_count: None,
                    });
                }
            }
        }
        // The directory.
        let view = View::Authenticated {
            org: actor.account.org_id,
            viewer: me,
        };
        let query = Query {
            filter: Filter::Text(text.to_owned()),
            sort: SortBy::Given,
            after: None,
        };
        for entry in self
            .directory()
            .search(&view, &query, PER_SOURCE)
            .await?
            .entries
        {
            for email in &entry.emails {
                candidates.push(Candidate {
                    name: Some(entry.display_name.clone()),
                    email: Some(email.clone()),
                    source: SuggestionSource::Directory,
                    contact: Some(SuggestionRef::Directory {
                        org: actor.account.org_id,
                        entry: entry.id,
                    }),
                    is_group: false,
                    member_count: None,
                });
            }
        }
        // Recent recipients whose address or name starts with the text.
        let folded = rp_vcard::fold(text.trim());
        let rows = self.recent_rows(me);
        let mut usage = HashMap::new();
        let mut recent = 0;
        for row in &rows {
            usage.insert(
                row.address.clone(),
                Usage {
                    send_count: row.send_count,
                    last_sent_at: row.last_sent_at,
                },
            );
            let name_hit = row.name.as_deref().is_some_and(|n| {
                rp_vcard::fold(n).starts_with(&folded)
                    || words(&rp_vcard::fold(n))
                        .iter()
                        .any(|w| w.starts_with(&folded))
            });
            if recent < PER_SOURCE && (row.address.starts_with(&folded) || name_hit) {
                recent += 1;
                candidates.push(Candidate {
                    name: row.name.clone(),
                    email: Some(row.address.clone()),
                    source: SuggestionSource::Recent,
                    contact: None,
                    is_group: false,
                    member_count: None,
                });
            }
        }
        Ok(rank(
            text,
            candidates,
            &usage,
            crate::request::unix_now(),
            limit,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(name: Option<&str>, email: Option<&str>, source: SuggestionSource) -> Candidate {
        Candidate {
            name: name.map(str::to_owned),
            email: email.map(str::to_owned),
            source,
            contact: None,
            is_group: false,
            member_count: None,
        }
    }

    /// The scoring table of section 3.4, row by row.
    #[test]
    fn the_scoring_table() {
        use SuggestionSource::*;
        let now = 1_000_000_000;
        let fresh = Usage {
            send_count: 3,
            last_sent_at: now - 86_400,
        };
        let old = Usage {
            send_count: 50,
            last_sent_at: now - 60 * 86_400,
        };
        let cases: Vec<(&str, Candidate, Option<Usage>, i64)> = vec![
            // match 4: the whole address.
            (
                "ana@example.org",
                candidate(Some("Ana García"), Some("ana@example.org"), Personal),
                None,
                440,
            ),
            // match 3: the address starts with it, or the name's first word.
            (
                "ana",
                candidate(None, Some("ana@example.org"), Recent),
                None,
                330,
            ),
            (
                "gar",
                candidate(Some("García Ana"), Some("x@y.test"), Shared),
                None,
                320,
            ),
            (
                "ana gar",
                candidate(Some("Ana García"), Some("x@y.test"), Directory),
                None,
                310,
            ),
            // match 2: another word of the name, a piece of the address.
            (
                "garc",
                candidate(Some("Ana García"), Some("x@y.test"), Personal),
                None,
                240,
            ),
            (
                "example",
                candidate(None, Some("ana@example.org"), Directory),
                None,
                210,
            ),
            // match 1: matched elsewhere.
            (
                "acme",
                candidate(Some("Ana García"), Some("x@y.test"), Personal),
                None,
                140,
            ),
            // Usage: the count, capped at 20, and 10 for the last 30 days.
            (
                "ana",
                candidate(Some("Ana"), Some("a@y.test"), Personal),
                Some(fresh),
                340 + 3 + 10,
            ),
            (
                "ana",
                candidate(Some("Ana"), Some("a@y.test"), Personal),
                Some(old),
                340 + 20,
            ),
        ];
        for (text, c, usage, expected) in cases {
            assert_eq!(score(text, &c, usage, now), expected, "{text:?} {c:?}");
        }
    }

    #[test]
    fn the_same_address_is_merged_with_the_best_score_and_the_preferred_name() {
        use SuggestionSource::*;
        let candidates = vec![
            candidate(None, Some("ana@example.org"), Recent),
            candidate(Some("Ana (directory)"), Some("ANA@example.org"), Directory),
            candidate(Some("Ana from Eva"), Some("ana@example.org"), Shared),
            candidate(Some("Ana Ruiz"), Some("aruiz@example.org"), Directory),
        ];
        let ranked = rank("ana", candidates, &HashMap::new(), 0, 10);
        assert_eq!(ranked.len(), 2);
        // Recent outscores shared and directory; the shared card's name wins.
        assert_eq!(ranked[0].email.as_deref(), Some("ana@example.org"));
        assert_eq!(ranked[0].source, Recent);
        assert_eq!(ranked[0].name.as_deref(), Some("Ana from Eva"));
        assert_eq!(ranked[1].email.as_deref(), Some("aruiz@example.org"));
    }

    #[test]
    fn groups_come_after_individuals_of_the_same_score_and_ties_go_by_name() {
        use SuggestionSource::*;
        let group = Candidate {
            is_group: true,
            member_count: Some(6),
            contact: Some(SuggestionRef::Card {
                owner: AccountId(uuid::Uuid::nil()),
                id: 9,
            }),
            ..candidate(Some("Analytics team"), None, Personal)
        };
        let candidates = vec![
            group,
            candidate(Some("Anabel"), Some("z@y.test"), Personal),
            candidate(Some("Ana"), Some("b@y.test"), Personal),
        ];
        let ranked = rank("ana", candidates, &HashMap::new(), 0, 10);
        let names: Vec<&str> = ranked.iter().map(|s| s.name.as_deref().unwrap()).collect();
        assert_eq!(names, ["Ana", "Anabel", "Analytics team"]);
        assert!(ranked[2].is_group && ranked[2].email.is_none());
        // The limit applies after ranking.
        assert_eq!(
            rank(
                "ana",
                vec![candidate(None, Some("a@b.c"), Recent)],
                &HashMap::new(),
                0,
                0
            )
            .len(),
            0
        );
    }

    #[test]
    fn accents_and_case_do_not_matter() {
        assert_eq!(match_level("GARCIA", Some("Ana García"), None), 2);
        assert_eq!(match_level("José", Some("jose perez"), None), 3);
        assert_eq!(match_level("", Some("x"), None), 0);
    }
}
