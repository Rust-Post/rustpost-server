//! `ContactCard/get`, `/query` and `/set` (docs/contacts.md sections 5.3 to
//! 5.5), and the contacts blobs of section 5.8.

use crate::Download;
use crate::address_book::{KIND_CARD, directory_refusal, set_failure, state};
use crate::directory::{self, Plan};
use crate::ids::{self, ContactBlob};
use crate::jscontact::{self, Changes, Facts, PhotoChange};
use crate::request::{
    Args, ContactsAccount, Ctx, MethodError, MethodResult, check_if_in_state, null_if_empty,
    opt_ids, opt_object, opt_uint, properties, select, set_error, unix_now,
};
use rp_contacts::{
    Actor, CardFilter, CardMeta, CardQuery, Contacts, ContactsError, Precondition, SortBy,
    StoredCard,
};
use rp_core::AccountId;
use rp_mail::{Account, Mail};
use rp_vcard::{Binary, BinaryData, Kind};
use serde_json::{Map, Value, json};

/// Default and maximum `limit` of `ContactCard/query` (section 5.4).
pub(crate) const MAX_QUERY_LIMIT: u64 = 500;
/// What one directory search may return (section 3.3).
pub(crate) const MAX_DIRECTORY_RESULTS: usize = 1_000;
/// Operators may nest this deep (section 5.4).
const MAX_FILTER_DEPTH: usize = 3;

/// A filter of section 5.4, before it is given to a store or the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cond {
    All,
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    Leaf(&'static str, String),
}

const CONDITIONS: &[&str] = &[
    "inAddressBook",
    "uid",
    "hasMember",
    "kind",
    "text",
    "name",
    "organization",
    "email",
    "phone",
];

fn unsupported(why: impl Into<String>) -> MethodError {
    MethodError::new("unsupportedFilter", why)
}

pub(crate) fn parse_filter(value: Option<&Value>, depth: usize) -> Result<Cond, MethodError> {
    let map = match value {
        None | Some(Value::Null) => return Ok(Cond::All),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(unsupported("filter must be an object")),
    };
    if let Some(operator) = map.get("operator") {
        if depth >= MAX_FILTER_DEPTH {
            return Err(unsupported("filters nest at most 3 operators deep"));
        }
        let Some(Value::Array(conditions)) = map.get("conditions") else {
            return Err(unsupported("an operator needs conditions"));
        };
        let parts = conditions
            .iter()
            .map(|c| parse_filter(Some(c), depth + 1))
            .collect::<Result<Vec<_>, _>>()?;
        return match operator.as_str() {
            Some("AND") => Ok(Cond::And(parts)),
            Some("OR") => Ok(Cond::Or(parts)),
            Some("NOT") => Ok(Cond::Not(Box::new(Cond::Or(parts)))),
            _ => Err(unsupported("operator is AND, OR or NOT")),
        };
    }
    let mut leaves = Vec::new();
    for (key, value) in map {
        let Some(name) = CONDITIONS.iter().find(|c| **c == key) else {
            return Err(unsupported(format!("{key} is not a supported filter")));
        };
        let value = value
            .as_str()
            .ok_or_else(|| unsupported(format!("{key} must be a string")))?;
        leaves.push(Cond::Leaf(name, value.to_owned()));
    }
    Ok(match leaves.len() {
        0 => Cond::All,
        1 => leaves.remove(0),
        _ => Cond::And(leaves),
    })
}

/// The filter for a personal or shared account; `None` is every card.
pub(crate) fn card_filter(cond: &Cond) -> Option<CardFilter> {
    let all = |parts: &[Cond]| parts.iter().filter_map(card_filter).collect::<Vec<_>>();
    match cond {
        Cond::All => None,
        Cond::And(parts) => {
            let parts = all(parts);
            (!parts.is_empty()).then_some(CardFilter::And(parts))
        }
        // An OR with an "everything" branch is everything.
        Cond::Or(parts) if parts.iter().any(|p| card_filter(p).is_none()) => None,
        Cond::Or(parts) => Some(CardFilter::Or(all(parts))),
        Cond::Not(part) => Some(match card_filter(part) {
            Some(inner) => CardFilter::Not(Box::new(inner)),
            None => CardFilter::Or(Vec::new()),
        }),
        Cond::Leaf(key, value) => Some(match *key {
            // An id of another kind names no book: nothing matches.
            "inAddressBook" => match ids::parse_address_book(value) {
                Some(book) => CardFilter::InBook(book),
                None => CardFilter::Or(Vec::new()),
            },
            "uid" => CardFilter::Uid(value.clone()),
            "hasMember" => CardFilter::HasMember(value.clone()),
            "kind" => CardFilter::Kind(value.clone()),
            "text" => CardFilter::Text(value.clone()),
            "name" => CardFilter::Name(value.clone()),
            "organization" => CardFilter::Organization(value.clone()),
            "email" => CardFilter::Email(value.clone()),
            _ => CardFilter::Phone(value.clone()),
        }),
    }
}

/// The plan for the directory account.
pub(crate) fn directory_plan(cond: &Cond) -> Result<Plan, MethodError> {
    Ok(match cond {
        Cond::All => Plan::Everything,
        Cond::And(parts) => Plan::and(parts.iter().map(directory_plan).collect::<Result<_, _>>()?),
        Cond::Or(parts) => Plan::or(parts.iter().map(directory_plan).collect::<Result<_, _>>()?),
        Cond::Not(part) => Plan::not(directory_plan(part)?),
        Cond::Leaf(key, value) => directory::condition(key, value)?,
    })
}

fn sort_of(args: &Args, directory: bool) -> Result<(SortBy, bool), MethodError> {
    let bad = || {
        MethodError::new(
            "unsupportedSort",
            "sort by name/given, name/surname, created or updated",
        )
    };
    let sort = match args.get("sort") {
        None | Some(Value::Null) => return Ok((SortBy::Given, true)),
        Some(Value::Array(list)) if list.len() == 1 => &list[0],
        Some(Value::Array(list)) if list.is_empty() => return Ok((SortBy::Given, true)),
        _ => return Err(bad()),
    };
    let property = sort
        .get("property")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    let ascending = sort
        .get("isAscending")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let by = match property {
        "name/given" => SortBy::Given,
        "name/surname" => SortBy::Surname,
        "created" if !directory => SortBy::Created,
        "updated" if !directory => SortBy::Updated,
        _ => return Err(bad()),
    };
    Ok((by, ascending))
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let directory = matches!(account, ContactsAccount::Directory(_));
    if args.get("anchor").is_some_and(|a| !a.is_null()) {
        return Err(MethodError::invalid(
            "anchor is not supported: use position (ContactIndex/get)",
        ));
    }
    let cond = parse_filter(args.get("filter"), 0)?;
    let (sort, ascending) = sort_of(args, directory)?;
    let position = match args.get("position") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| MethodError::invalid("position must be a non-negative integer"))?,
    };
    let limit = opt_uint(args, "limit")?
        .unwrap_or(MAX_QUERY_LIMIT)
        .min(MAX_QUERY_LIMIT) as usize;
    let calculate_total = crate::request::opt_bool(args, "calculateTotal")?;
    let query_state = state(ctx, account, KIND_CARD).await?;
    let (ids, total) = match account {
        ContactsAccount::Directory(org) => {
            let plan = directory_plan(&cond)?;
            directory::query(ctx, org, plan, sort, ascending, position, limit).await?
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => {
            let page = ctx
                .contacts()
                .query(
                    &ctx.contacts_actor(),
                    owner.id,
                    &CardQuery {
                        filter: card_filter(&cond),
                        sort,
                        ascending,
                        position,
                        limit,
                        calculate_total,
                    },
                )
                .await?;
            let total = page.total.unwrap_or_default();
            (page.ids.into_iter().map(ids::card).collect(), total)
        }
    };
    let mut answer = json!({
        "accountId": account.id(),
        "queryState": query_state,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
    });
    if calculate_total {
        answer["total"] = json!(total);
    }
    Ok(answer)
}

/// The JSContact object of a stored card.
pub(crate) fn stored_json(stored: &StoredCard) -> Map<String, Value> {
    let meta = &stored.meta;
    let facts = Facts {
        id: ids::card(meta.id),
        book: ids::address_book(meta.book),
        uid: &meta.uid,
        created: Some(meta.created_at),
        updated: meta.updated_at,
        photo_blob: Some(ids::contact_blob(ContactBlob::Photo(meta.id))),
    };
    jscontact::to_json(&stored.card, &facts)
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let wanted = properties(args, "properties", jscontact::CARD_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let card_state = state(ctx, account, KIND_CARD).await?;
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match account {
        ContactsAccount::Directory(org) => {
            let ids = match ids {
                Some(ids) => ids,
                None => {
                    let (ids, total) = directory::query(
                        ctx,
                        org,
                        Plan::Everything,
                        SortBy::Given,
                        true,
                        0,
                        crate::MAX_OBJECTS_IN_GET + 1,
                    )
                    .await?;
                    if total as usize > crate::MAX_OBJECTS_IN_GET {
                        return Err(MethodError::new(
                            "requestTooLarge",
                            "the directory is too large to get whole: query it",
                        ));
                    }
                    ids
                }
            };
            let view = directory::view(ctx, org);
            for id in ids {
                let entry = match ids::parse_directory_card(&id) {
                    Some(n) => contacts.directory().entry(&view, n).await?,
                    None => None,
                };
                match entry {
                    Some(entry) => {
                        let object = directory::card_json(ctx, org, &entry).await?;
                        list.push(select(object, wanted.as_deref()));
                    }
                    None => not_found.push(json!(id)),
                }
            }
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => {
            let ids = match ids {
                Some(ids) => ids,
                None => {
                    let page = contacts
                        .query(
                            &actor,
                            owner.id,
                            &CardQuery {
                                limit: crate::MAX_OBJECTS_IN_GET + 1,
                                ..CardQuery::default()
                            },
                        )
                        .await?;
                    if page.ids.len() > crate::MAX_OBJECTS_IN_GET {
                        return Err(MethodError::new(
                            "requestTooLarge",
                            "too many cards to get whole: query them",
                        ));
                    }
                    page.ids.into_iter().map(ids::card).collect()
                }
            };
            let numbers: Vec<i64> = ids.iter().filter_map(|id| ids::parse_card(id)).collect();
            let found = contacts.cards(&actor, owner.id, &numbers).await?;
            for id in ids {
                let stored =
                    ids::parse_card(&id).and_then(|n| found.iter().find(|s| s.meta.id == n));
                match stored {
                    Some(stored) => list.push(select(stored_json(stored), wanted.as_deref())),
                    None => not_found.push(json!(id)),
                }
            }
        }
    }
    Ok(json!({
        "accountId": account.id(),
        "state": card_state,
        "list": list,
        "notFound": not_found,
    }))
}

// --- set ----------------------------------------------------------------

/// The photo of a change, checked (section 2.6): an upload of one of the
/// four image types, at most 256 KiB. `Err` is the SetError.
async fn resolve_photo(
    ctx: &Ctx<'_>,
    change: &Option<PhotoChange>,
    card: Option<i64>,
) -> Result<Result<Option<Option<Binary>>, Value>, MethodError> {
    let invalid = |why: &str| set_error("invalidProperties", why, &["media"]);
    Ok(Ok(match change {
        None => None,
        Some(PhotoChange::Remove) => Some(None),
        Some(PhotoChange::Keep(blob)) => {
            if card
                .map(|n| ids::contact_blob(ContactBlob::Photo(n)))
                .as_ref()
                == Some(blob)
            {
                None
            } else {
                return Ok(Err(invalid("blobId is not an upload or this card's photo")));
            }
        }
        Some(PhotoChange::Upload(blob)) => {
            let Some(hash) = ids::parse_upload_blob(blob) else {
                return Ok(Err(invalid("blobId is not an upload")));
            };
            let Some(upload) = ctx.mail.upload(ctx.account.id, &hash).await? else {
                return Ok(Err(invalid("no such upload")));
            };
            if upload.size > jscontact::MAX_PHOTO as u64 {
                return Ok(Err(set_error(
                    "tooLarge",
                    "photos are at most 256 KiB",
                    &["media"],
                )));
            }
            let bytes = ctx.mail.upload_bytes(ctx.account, &upload).await?;
            if bytes.len() > jscontact::MAX_PHOTO {
                return Ok(Err(set_error(
                    "tooLarge",
                    "photos are at most 256 KiB",
                    &["media"],
                )));
            }
            let Some(media_type) = rp_vcard::image_type(&bytes) else {
                return Ok(Err(invalid(
                    "the photo is not a JPEG, PNG, GIF or WebP image",
                )));
            };
            Some(Some(Binary {
                media_type: Some(media_type.to_owned()),
                data: BinaryData::Inline(bytes),
            }))
        }
    }))
}

/// Members written through JMAP are `mailto:` URIs or UIDs of cards in the
/// same book (section 5.3). `Err` is the SetError.
async fn check_members(
    ctx: &Ctx<'_>,
    owner: AccountId,
    book: i64,
    added: &[String],
) -> Result<Result<(), Value>, MethodError> {
    if added.len() > rp_vcard::Limits::STORED.max_members {
        return Ok(Err(set_error(
            "invalidProperties",
            "too many members",
            &["members"],
        )));
    }
    for member in added {
        if let Some(address) = member.strip_prefix("mailto:") {
            if rp_mail::valid_address(address) {
                continue;
            }
            return Ok(Err(set_error(
                "invalidProperties",
                format!("{member} is not an address"),
                &["members"],
            )));
        }
        let bare = member.strip_prefix("urn:uuid:").unwrap_or(member);
        let filter = CardFilter::And(vec![
            CardFilter::InBook(book),
            CardFilter::Or(vec![
                CardFilter::Uid(member.clone()),
                CardFilter::Uid(bare.to_owned()),
            ]),
        ]);
        let page = ctx
            .contacts()
            .query(
                &ctx.contacts_actor(),
                owner,
                &CardQuery {
                    filter: Some(filter),
                    limit: 1,
                    ..CardQuery::default()
                },
            )
            .await?;
        if page.ids.is_empty() {
            return Ok(Err(set_error(
                "invalidProperties",
                format!("{member} is not a card of this address book"),
                &["members"],
            )));
        }
    }
    Ok(Ok(()))
}

/// The single book a create names, writable by the user. `Err` is the
/// SetError.
async fn target_book(
    contacts: &Contacts,
    actor: &Actor<'_>,
    owner: AccountId,
    books: &[String],
) -> Result<Result<i64, Value>, MethodError> {
    let invalid = |why: &str| set_error("invalidProperties", why, &["addressBookIds"]);
    let [book] = books else {
        return Ok(Err(invalid("a card is in exactly one address book")));
    };
    let Some(number) = ids::parse_address_book(book) else {
        return Ok(Err(invalid("no such address book")));
    };
    match contacts.book(actor, owner, number).await {
        Ok(view) if view.access.can_write() => Ok(Ok(number)),
        Ok(_) => Ok(Err(set_error(
            "forbidden",
            "the address book is read-only",
            &[],
        ))),
        Err(ContactsError::NotFound) => Ok(Err(invalid("no such address book"))),
        Err(error) => Err(error.into()),
    }
}

fn the_four_maps(object: &Map<String, Value>, with_media: bool) -> Map<String, Value> {
    let mut out = Map::new();
    for key in ["emails", "phones", "addresses", "links"] {
        out.insert(
            key.into(),
            object.get(key).cloned().unwrap_or_else(|| json!({})),
        );
    }
    if with_media {
        out.insert(
            "media".into(),
            object.get("media").cloned().unwrap_or(Value::Null),
        );
    }
    out
}

async fn create_one(
    ctx: &Ctx<'_>,
    owner: AccountId,
    object: &Value,
) -> Result<Result<(CardMeta, Value), Value>, MethodError> {
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();
    let changes = match jscontact::parse_changes(object, true) {
        Ok(changes) => changes,
        Err(error) => return Ok(Err(error)),
    };
    let books = match &changes.books {
        Some(jscontact::SetChange::Replace(books)) => books.clone(),
        _ => {
            return Ok(Err(set_error(
                "invalidProperties",
                "addressBookIds is required",
                &["addressBookIds"],
            )));
        }
    };
    let books: Vec<String> = books
        .iter()
        .map(|b| ctx.resolve_id(b).unwrap_or_default())
        .collect();
    let book = match target_book(contacts, &actor, owner, &books).await? {
        Ok(book) => book,
        Err(error) => return Ok(Err(error)),
    };
    let is_group = changes.kind == Some(Kind::Group);
    let named = matches!(&changes.name, Some(Some(_)));
    let has_org = matches!(&changes.organization, Some(Some(_)));
    let has_email = changes.emails.as_ref().is_some_and(|e| !e.is_empty());
    if (is_group && !named) || (!is_group && !named && !has_org && !has_email) {
        let why = if is_group {
            "a group needs a name"
        } else {
            "a card needs a name, an organization or an email"
        };
        return Ok(Err(set_error("invalidProperties", why, &["name"])));
    }
    if changes.members.is_some() && !is_group {
        return Ok(Err(set_error(
            "invalidProperties",
            "only groups have members",
            &["members"],
        )));
    }
    if let Some(members) = &changes.members {
        let added = members.apply(&[]);
        if let Err(error) = check_members(ctx, owner, book, &added).await? {
            return Ok(Err(error));
        }
    }
    let photo = match resolve_photo(ctx, &changes.photo, None).await? {
        Ok(photo) => photo,
        Err(error) => return Ok(Err(error)),
    };
    let generated = changes.uid.is_none();
    let uid = changes
        .uid
        .clone()
        .unwrap_or_else(|| format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    let card = jscontact::new_card(&uid, &changes, photo, unix_now());
    let put = match contacts.create(&actor, owner, book, card).await {
        Ok(put) => put,
        Err(error) => return Ok(Err(set_failure(error, "name")?)),
    };
    let stored = contacts.card(&actor, owner, put.meta.id).await?;
    let object = stored_json(&stored);
    let mut answer = the_four_maps(&object, changes.photo.is_some());
    answer.insert("id".into(), json!(ids::card(put.meta.id)));
    if generated {
        answer.insert("uid".into(), json!(uid));
    }
    answer.insert("created".into(), object["created"].clone());
    answer.insert("updated".into(), object["updated"].clone());
    Ok(Ok((put.meta, Value::Object(answer))))
}

async fn update_one(
    ctx: &Ctx<'_>,
    owner: AccountId,
    id: i64,
    patch: &Value,
) -> Result<Result<Value, Value>, MethodError> {
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();
    let stored = match contacts.card(&actor, owner, id).await {
        Ok(stored) => stored,
        Err(ContactsError::NotFound) => return Ok(Err(set_error("notFound", "no such card", &[]))),
        Err(error) => return Err(error.into()),
    };
    let book = contacts.book(&actor, owner, stored.meta.book).await?;
    if !book.access.can_write() {
        return Ok(Err(set_error(
            "forbidden",
            "the address book is read-only",
            &[],
        )));
    }
    let changes: Changes = match jscontact::parse_changes(patch, false) {
        Ok(changes) => changes,
        Err(error) => return Ok(Err(error)),
    };
    // Where the card ends up.
    let mut target = stored.meta.book;
    if let Some(books) = &changes.books {
        let current = vec![ids::address_book(stored.meta.book)];
        let next: Vec<String> = books
            .apply(&current)
            .iter()
            .map(|b| ctx.resolve_id(b).unwrap_or_default())
            .collect();
        target = match target_book(contacts, &actor, owner, &next).await? {
            Ok(book) => book,
            Err(error) => return Ok(Err(error)),
        };
    }
    if let Some(members) = &changes.members {
        if stored.card.kind() != Kind::Group {
            return Ok(Err(set_error(
                "invalidProperties",
                "only groups have members",
                &["members"],
            )));
        }
        let current = stored.card.members();
        let added: Vec<String> = members
            .apply(&current)
            .into_iter()
            .filter(|m| !current.contains(m))
            .collect();
        if let Err(error) = check_members(ctx, owner, stored.meta.book, &added).await? {
            return Ok(Err(error));
        }
    }
    let photo = match resolve_photo(ctx, &changes.photo, Some(id)).await? {
        Ok(photo) => photo,
        Err(error) => return Ok(Err(error)),
    };
    let mut answer = Value::Null;
    if changes.touches_card() {
        let mut card = stored.card.clone();
        // A card stored without a UID gets the derived one written.
        if card.uid().is_none() {
            card.set_uid(&stored.meta.uid);
        }
        jscontact::apply(&mut card, &changes, photo);
        let now = unix_now();
        card.touch(now);
        let put = contacts
            .put(
                &actor,
                owner,
                stored.meta.book,
                &stored.meta.resource_name,
                card,
                Precondition::IfMatch(stored.meta.etag()),
            )
            .await;
        if let Err(error) = put {
            return Ok(Err(set_failure(error, "name")?));
        }
        answer = json!({ "updated": rp_mime::timestamp_rfc3339(now) });
    }
    if target != stored.meta.book {
        let moved = contacts
            .move_card(
                &actor,
                owner,
                stored.meta.book,
                &stored.meta.resource_name,
                target,
                &stored.meta.resource_name,
                Precondition::None,
            )
            .await;
        if let Err(error) = moved {
            return Ok(Err(set_failure(error, "addressBookIds")?));
        }
    }
    Ok(Ok(answer))
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let old_state = state(ctx, account, KIND_CARD).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many objects in one ContactCard/set",
        ));
    }
    let owner = match account {
        ContactsAccount::Directory(_) => {
            return Ok(directory_refusal(
                &account, &old_state, create, update, destroy,
            ));
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => owner.id,
    };
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (key, object) in create {
        match create_one(ctx, owner, &object).await? {
            Ok((meta, answer)) => {
                ctx.record_created(&key, &ids::card(meta.id));
                created.insert(key, answer);
            }
            Err(error) => {
                not_created.insert(key, error);
            }
        }
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        let Some(number) = ids::parse_card(&resolved) else {
            not_updated.insert(id, set_error("notFound", "no such card", &[]));
            continue;
        };
        match update_one(ctx, owner, number, &patch).await? {
            Ok(answer) => {
                updated.insert(id, answer);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        let Some(number) = ids::parse_card(&resolved) else {
            not_destroyed.insert(id, set_error("notFound", "no such card", &[]));
            continue;
        };
        let meta = match contacts.card(&actor, owner, number).await {
            Ok(stored) => stored.meta,
            Err(ContactsError::NotFound) => {
                not_destroyed.insert(id, set_error("notFound", "no such card", &[]));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match contacts
            .delete(
                &actor,
                owner,
                meta.book,
                &meta.resource_name,
                Precondition::None,
            )
            .await
        {
            Ok(()) => destroyed.push(json!(id)),
            Err(error) => {
                not_destroyed.insert(id, set_failure(error, "id")?);
            }
        }
    }

    Ok(json!({
        "accountId": account.id(),
        "oldState": old_state,
        "newState": state(ctx, account, KIND_CARD).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

// --- blobs --------------------------------------------------------------

const VCARD: &str = "text/vcard; charset=utf-8";

/// A contacts blob (section 5.8) in the account the download URL names.
pub(crate) async fn download(
    _mail: &Mail,
    contacts: &Contacts,
    account: &Account,
    account_id: &str,
    blob: ContactBlob,
) -> Result<Option<Download>, ContactsError> {
    let actor = Actor { account };
    if let ContactBlob::DirectoryCard(entry) = blob {
        if ids::parse_directory_account(account_id) != Some(account.org_id) {
            return Ok(None);
        }
        let view = rp_contacts::View::Authenticated {
            org: account.org_id,
            viewer: account.id,
        };
        let directory = contacts.directory();
        let Some(entry) = directory.entry(&view, entry).await? else {
            return Ok(None);
        };
        let keys = directory.keys(account.org_id, entry.id).await?;
        let card = directory.card(&entry, &keys, rp_vcard::Version::V3);
        return Ok(Some(Download {
            bytes: card.to_text().into_bytes(),
            content_type: VCARD.into(),
        }));
    }
    let Ok(owner) = account_id.parse::<AccountId>() else {
        return Ok(None);
    };
    let found = match blob {
        ContactBlob::Book(book) => {
            contacts
                .export(&actor, owner, book)
                .await
                .map(|bytes| Download {
                    bytes,
                    content_type: VCARD.into(),
                })
        }
        ContactBlob::Card(id) => contacts
            .card(&actor, owner, id)
            .await
            .map(|stored| Download {
                bytes: stored.card.to_text().into_bytes(),
                content_type: VCARD.into(),
            }),
        ContactBlob::Photo(id) => match contacts.card(&actor, owner, id).await {
            Ok(stored) => match stored.card.photo() {
                Some(Binary {
                    data: BinaryData::Inline(bytes),
                    ..
                }) => Ok(Download {
                    content_type: rp_vcard::image_type(&bytes)
                        .unwrap_or("application/octet-stream")
                        .to_owned(),
                    bytes,
                }),
                _ => return Ok(None),
            },
            Err(error) => Err(error),
        },
        ContactBlob::DirectoryCard(_) => unreachable!("answered above"),
    };
    match found {
        Ok(download) => Ok(Some(download)),
        Err(ContactsError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}
