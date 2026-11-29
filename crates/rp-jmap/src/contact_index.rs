//! `ContactIndex/get` (docs/contacts.md section 5.7): the letters of the
//! jump bar, each with the query position of its first card.
//!
//! In a personal or shared account the filter is the selection of books
//! (`inAddressBook`, alone or OR-ed), as the People list asks for it; the
//! store keeps a letter index per book. In the directory account any query
//! filter works.

use crate::contact_card::{Cond, card_filter, directory_plan, parse_filter};
use crate::directory::{self, Plan};
use crate::ids;
use crate::request::{Args, ContactsAccount, Ctx, MethodError, MethodResult};
use rp_contacts::{CardQuery, Query, SortBy};
use serde_json::{Value, json};

fn sort_of(args: &Args) -> Result<SortBy, MethodError> {
    match args.get("sort") {
        None | Some(Value::Null) => Ok(SortBy::Given),
        Some(Value::String(s)) if s == "name/given" => Ok(SortBy::Given),
        Some(Value::String(s)) if s == "name/surname" => Ok(SortBy::Surname),
        _ => Err(MethodError::new(
            "unsupportedSort",
            "sort is name/given or name/surname",
        )),
    }
}

/// First letters of sorted keys with the position of the first of each;
/// digits and symbols as `#`.
fn letters_of(keys: impl Iterator<Item = String>) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for (position, key) in keys.enumerate() {
        let letter = match key.chars().next() {
            Some(c) if c.is_alphabetic() => c.to_uppercase().collect::<String>(),
            _ => "#".to_owned(),
        };
        if out.last().is_none_or(|(l, _)| *l != letter) {
            out.push((letter, position as u64));
        }
    }
    out
}

/// `(letter, position)` pairs with the count of each, up to `total`.
fn with_counts(letters: Vec<(String, u64)>, total: u64) -> Vec<Value> {
    let mut out = Vec::with_capacity(letters.len());
    for (i, (letter, position)) in letters.iter().enumerate() {
        let next = letters.get(i + 1).map_or(total, |(_, p)| *p);
        out.push(json!({ "letter": letter, "position": position, "count": next.saturating_sub(*position) }));
    }
    out
}

/// The books a filter selects: `None` for every book, `Err` for a filter
/// that is not a selection of books.
fn books_of(cond: &Cond) -> Result<Option<Vec<i64>>, MethodError> {
    let unsupported = || {
        MethodError::new(
            "unsupportedFilter",
            "ContactIndex/get takes inAddressBook conditions, alone or OR-ed",
        )
    };
    match cond {
        Cond::All => Ok(None),
        Cond::Leaf("inAddressBook", id) => {
            Ok(Some(ids::parse_address_book(id).into_iter().collect()))
        }
        Cond::Or(parts) => {
            let mut books = Vec::new();
            for part in parts {
                match books_of(part)? {
                    Some(list) => books.extend(list),
                    None => return Ok(None),
                }
            }
            Ok(Some(books))
        }
        Cond::And(parts) if parts.len() == 1 => books_of(&parts[0]),
        _ => Err(unsupported()),
    }
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let cond = parse_filter(args.get("filter"), 0)?;
    let sort = sort_of(args)?;
    let (letters, total) = match account {
        ContactsAccount::Directory(org) => {
            let view = directory::view(ctx, org);
            let dir = ctx.contacts().directory();
            match directory_plan(&cond)? {
                Plan::Nothing => (Vec::new(), 0),
                Plan::Everything => {
                    let (_, total) = dir.window(&view, sort, 0, 0).await?;
                    (dir.letters(&view, sort).await?, total)
                }
                Plan::Search(filter) => {
                    let query = Query {
                        filter,
                        sort,
                        after: None,
                    };
                    let page = dir
                        .search(&view, &query, crate::contact_card::MAX_DIRECTORY_RESULTS)
                        .await?;
                    let keys = page.entries.iter().map(|e| match sort {
                        SortBy::Surname => e.sort_surname.clone(),
                        _ => e.sort_given.clone(),
                    });
                    (letters_of(keys), page.entries.len() as u64)
                }
            }
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => {
            let contacts = ctx.contacts();
            let actor = ctx.contacts_actor();
            let books = match books_of(&cond)? {
                Some(books) => books,
                None => contacts
                    .books_of(&actor, owner.id)
                    .await?
                    .iter()
                    .map(|b| b.id)
                    .collect(),
            };
            let letters = contacts.letters(&actor, owner.id, &books, sort).await?;
            let page = contacts
                .query(
                    &actor,
                    owner.id,
                    &CardQuery {
                        filter: card_filter(&cond),
                        limit: 1,
                        calculate_total: true,
                        ..CardQuery::default()
                    },
                )
                .await?;
            (letters, page.total.unwrap_or_default())
        }
    };
    Ok(json!({
        "accountId": account.id(),
        "total": total,
        "letters": with_counts(letters, total),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_group_symbols_and_count_up_to_the_total() {
        let keys = ["1st", "ana", "angel", "bea", "zoe"].map(str::to_owned);
        let letters = letters_of(keys.into_iter());
        assert_eq!(
            with_counts(letters, 5),
            [
                json!({ "letter": "#", "position": 0, "count": 1 }),
                json!({ "letter": "A", "position": 1, "count": 2 }),
                json!({ "letter": "B", "position": 3, "count": 1 }),
                json!({ "letter": "Z", "position": 4, "count": 1 }),
            ]
        );
    }
}
