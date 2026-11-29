//! `ContactIndex/get` (docs/contacts.md section 5.7): the letters of the
//! jump bar, each with the query position of its first card.

use crate::contact_card::{Cond, card_filter, directory_plan, parse_filter};
use crate::directory::{self, Plan};
use crate::request::{Args, ContactsAccount, Ctx, MethodError, MethodResult};
use crate::rp_contacts::{Query, SortBy, letters_of};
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

/// `(letter, position)` pairs with the count of each, up to `total`.
fn with_counts(letters: Vec<(String, u64)>, total: u64) -> Vec<Value> {
    let mut out = Vec::with_capacity(letters.len());
    for (i, (letter, position)) in letters.iter().enumerate() {
        let next = letters.get(i + 1).map_or(total, |(_, p)| *p);
        out.push(json!({ "letter": letter, "position": position, "count": next - position }));
    }
    out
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
                    let keys = page.entries.iter().map(|e| {
                        let name = match sort {
                            SortBy::Given => format!(
                                "{} {}",
                                e.given_name.as_deref().unwrap_or(""),
                                e.surname.as_deref().unwrap_or("")
                            ),
                            SortBy::Surname => format!(
                                "{} {}",
                                e.surname.as_deref().unwrap_or(""),
                                e.given_name.as_deref().unwrap_or("")
                            ),
                        };
                        let name = name.trim().to_owned();
                        rp_vcard::fold(if name.is_empty() {
                            &e.display_name
                        } else {
                            &name
                        })
                    });
                    let letters = letters_of(keys);
                    (letters, page.entries.len() as u64)
                }
            }
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => {
            let filter = card_filter(&if cond == Cond::All { Cond::All } else { cond });
            ctx.contacts()
                .letters(&ctx.contacts_actor(), owner.id, &filter, sort)
                .await?
        }
    };
    Ok(json!({
        "accountId": account.id(),
        "total": total,
        "letters": with_counts(letters, total),
    }))
}
