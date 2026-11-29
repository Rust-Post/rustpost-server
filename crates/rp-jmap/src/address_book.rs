//! `AddressBook/get` and `AddressBook/set` (docs/contacts.md section 5.2),
//! and what the contacts methods share: states, rights and error mapping
//! (section 5.9).

use crate::ids;
use crate::request::{
    Args, ContactsAccount, Ctx, MethodError, MethodResult, check_if_in_state, into_map,
    null_if_empty, opt_bool, opt_ids, opt_object, properties, select, set_error,
};
use rp_contacts::{
    Access, BookChange, BookView, Contacts, ContactsError, NewBook, Refusal, ShareAccess,
};
use rp_core::AccountId;
use rp_mail::Mail;
use serde_json::{Map, Value, json};

/// The change-log kinds behind the JMAP states (docs/contacts.md 2.3).
pub(crate) const KIND_BOOK: &str = "address_book";
pub(crate) const KIND_CARD: &str = "contact_card";
pub(crate) const KIND_SHARE: &str = "address_book_share";
/// Shares per address book (section 2.11).
const MAX_SHARES: usize = 100;

const BOOK_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "description",
    "sortOrder",
    "isDefault",
    "isSubscribed",
    "shareWith",
    "myRights",
];

impl From<ContactsError> for MethodError {
    /// Refusals are answered per object; what reaches here failed.
    fn from(error: ContactsError) -> Self {
        match error {
            ContactsError::NotFound => MethodError::new("notFound", "not found"),
            ContactsError::Forbidden => MethodError::new("forbidden", "not allowed"),
            ContactsError::Refused(Refusal::FilterTooBroad) => MethodError::new(
                "unsupportedFilter",
                "the filter needs a term of at least 2 characters",
            ),
            other => {
                tracing::error!(error = %other, "jmap contacts method failed");
                MethodError::new("serverFail", "internal server error")
            }
        }
    }
}

/// The SetError for a refused change (section 5.9), or the method error
/// for a failure. `property` is named for invalid data.
pub(crate) fn set_failure(error: ContactsError, property: &str) -> Result<Value, MethodError> {
    let props: &[&str] = &[property];
    Ok(match error {
        ContactsError::NotFound => set_error("notFound", "not found", &[]),
        ContactsError::Forbidden => set_error("forbidden", "not allowed", &[]),
        ContactsError::PreconditionFailed => {
            set_error("stateMismatch", "the card changed meanwhile", &[])
        }
        ContactsError::Invalid(why) => set_error("invalidProperties", why.to_string(), props),
        ContactsError::Refused(why) => match why {
            Refusal::DefaultBook => set_error(
                "forbidden",
                "the default address book cannot be destroyed",
                &[],
            ),
            Refusal::ReadOnlyDirectory => set_error("forbidden", "the directory is read-only", &[]),
            Refusal::UidConflict { existing } => {
                let mut error = set_error("alreadyExists", "a card with this uid exists", &[]);
                error["existingId"] = json!(format!("N{existing}"));
                error
            }
            Refusal::TooLarge => set_error("tooLarge", "the card is too large", &[]),
            Refusal::PhotoTooLarge => set_error("tooLarge", "the photo is too large", &["media"]),
            Refusal::TooManyCards | Refusal::TooManyBooks => {
                set_error("overQuota", "too many address books or cards", &[])
            }
            Refusal::BookHasCards => {
                set_error("addressBookHasContents", "the address book has cards", &[])
            }
            Refusal::InvalidName => set_error("invalidProperties", "invalid name", &["name"]),
            Refusal::NotAnImage => set_error(
                "invalidProperties",
                "the photo is not a JPEG, PNG, GIF or WebP image",
                &["media"],
            ),
            Refusal::TooManyMembers => {
                set_error("invalidProperties", "too many members", &["members"])
            }
            Refusal::NotLocalUser | Refusal::ShareWithSelf | Refusal::TooManyShares => set_error(
                "invalidProperties",
                "address books are shared with other local users",
                &["shareWith"],
            ),
            Refusal::UidChanged => set_error("invalidProperties", "uid is immutable", &["uid"]),
            Refusal::NotAGroup => set_error("invalidProperties", "not a group", &["members"]),
            other => set_error("invalidProperties", format!("{other:?}"), props),
        },
        other => return Err(other.into()),
    })
}

/// The state of one kind in a personal or shared account: the account's
/// change-log state of that kind, as for calendars.
pub(crate) async fn state_of(
    mail: &Mail,
    _contacts: &Contacts,
    owner: AccountId,
    kind: &'static str,
) -> Result<String, MethodError> {
    Ok(mail.state(owner, kind).await?.to_string())
}

/// The state of books (`KIND_BOOK`) or cards (`KIND_CARD`) of an account;
/// in the directory account, the directory's change sequence (5.6).
pub(crate) async fn state(
    ctx: &Ctx<'_>,
    account: ContactsAccount<'_>,
    kind: &'static str,
) -> Result<String, MethodError> {
    match account {
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => {
            state_of(ctx.mail, ctx.contacts(), owner.id, kind).await
        }
        ContactsAccount::Directory(org) => {
            Ok(ctx.contacts().directory().state(org).await?.0.to_string())
        }
    }
}

pub(crate) fn rights(access: Access, is_default: bool) -> Value {
    let (write, owner) = match access {
        Access::Owner => (true, true),
        Access::Write => (true, false),
        Access::Read => (false, false),
    };
    json!({
        "mayRead": true,
        "mayWrite": write,
        "mayShare": owner,
        "mayDelete": owner && !is_default,
    })
}

fn share_rights(access: ShareAccess) -> Value {
    json!({
        "mayRead": true,
        "mayWrite": access == ShareAccess::Write,
        "mayShare": false,
        "mayDelete": false,
    })
}

fn share_with(view: &BookView) -> Value {
    if view.access != Access::Owner || view.shares.is_empty() {
        return Value::Null;
    }
    let map: Map<String, Value> = view
        .shares
        .iter()
        .map(|share| (ids::principal(share.grantee), share_rights(share.access)))
        .collect();
    Value::Object(map)
}

pub(crate) fn book_object(view: &BookView) -> Map<String, Value> {
    into_map(json!({
        "id": ids::address_book(view.id),
        "name": view.name,
        "description": view.description,
        "sortOrder": view.sort_order,
        "isDefault": view.is_default,
        "isSubscribed": view.access == Access::Owner || view.is_subscribed,
        "shareWith": share_with(view),
        "myRights": rights(view.access, view.is_default),
    }))
}

/// The directory account's single book (section 5.6).
fn directory_book() -> Map<String, Value> {
    into_map(json!({
        "id": ids::DIRECTORY_BOOK,
        "name": "Directory",
        "description": null,
        "sortOrder": 0,
        "isDefault": false,
        "isSubscribed": true,
        "shareWith": null,
        "myRights": rights(Access::Read, false),
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let wanted = properties(args, "properties", BOOK_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = state(ctx, account, KIND_BOOK).await?;
    let all: Vec<(String, Map<String, Value>)> = match account {
        ContactsAccount::Directory(_) => vec![(ids::DIRECTORY_BOOK.to_owned(), directory_book())],
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => ctx
            .contacts()
            .books_of(&ctx.contacts_actor(), owner.id)
            .await?
            .iter()
            .map(|v| (ids::address_book(v.id), book_object(v)))
            .collect(),
    };
    let (found, not_found): (Vec<Value>, Vec<String>) = match ids {
        None => (
            all.into_iter()
                .map(|(_, o)| select(o, wanted.as_deref()))
                .collect(),
            Vec::new(),
        ),
        Some(ids) => {
            let mut found = Vec::new();
            let mut missing = Vec::new();
            for id in ids {
                match all.iter().find(|(i, _)| *i == id) {
                    Some((_, o)) => found.push(select(o.clone(), wanted.as_deref())),
                    None => missing.push(id),
                }
            }
            (found, missing)
        }
    };
    Ok(json!({
        "accountId": account.id(),
        "state": state,
        "list": found,
        "notFound": not_found,
    }))
}

/// A `shareWith` value: `mayWrite` picks write, else read (section 5.2).
fn share_access(value: &Value) -> Result<ShareAccess, Value> {
    let bad = || {
        set_error(
            "invalidProperties",
            "invalid sharing rights",
            &["shareWith"],
        )
    };
    let Value::Object(rights) = value else {
        return Err(bad());
    };
    let flag = |name: &str| rights.get(name).and_then(Value::as_bool).unwrap_or(false);
    if !flag("mayRead") || flag("mayShare") || flag("mayDelete") {
        return Err(bad());
    }
    Ok(if flag("mayWrite") {
        ShareAccess::Write
    } else {
        ShareAccess::Read
    })
}

#[derive(Default)]
struct Fields {
    change: BookChange,
    share_replace: Option<Vec<(AccountId, ShareAccess)>>,
    share_patches: Vec<(AccountId, Option<ShareAccess>)>,
}

fn principal_of(id: &str) -> Result<AccountId, Value> {
    ids::parse_principal(id)
        .ok_or_else(|| set_error("invalidProperties", "unknown principal", &["shareWith"]))
}

fn fields(object: &Value, owner: bool, creating: bool) -> Result<Fields, Value> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidArguments", "expected an object", &[]));
    };
    let mut out = Fields::default();
    let sharee_may = ["name", "sortOrder", "isSubscribed"];
    for (key, value) in object {
        let bad = |what: &str| set_error("invalidProperties", what.to_owned(), &[key.as_str()]);
        let top = key.split('/').next().unwrap_or(key);
        if !owner && !sharee_may.contains(&top) {
            return Err(set_error(
                "forbidden",
                format!("{top} can only be changed by the owner"),
                &[],
            ));
        }
        match key.as_str() {
            "name" => {
                out.change.name = Some(match value {
                    // A sharee's null shows the owner's name again.
                    Value::Null if !owner => None,
                    Value::String(name) => Some(name.clone()),
                    _ => return Err(bad("name must be a string")),
                })
            }
            "description" => {
                out.change.description = Some(match value {
                    Value::Null => None,
                    Value::String(s) if s.chars().count() <= 1024 => Some(s.clone()),
                    _ => return Err(bad("description must be a string or null")),
                })
            }
            "sortOrder" => {
                let order = value.as_u64().and_then(|n| u32::try_from(n).ok());
                out.change.sort_order =
                    Some(order.ok_or_else(|| bad("sortOrder must be an unsigned integer"))?);
            }
            "isSubscribed" => {
                let subscribed = value
                    .as_bool()
                    .ok_or_else(|| bad("isSubscribed must be a boolean"))?;
                if owner && !subscribed {
                    return Err(bad("own address books are always subscribed"));
                }
                if !owner {
                    out.change.is_subscribed = Some(subscribed);
                }
            }
            "shareWith" => {
                let map = match value {
                    Value::Null => Map::new(),
                    Value::Object(map) => map.clone(),
                    _ => return Err(bad("shareWith must be an object or null")),
                };
                let mut shares = Vec::new();
                for (principal, rights) in map {
                    shares.push((principal_of(&principal)?, share_access(&rights)?));
                }
                out.share_replace = Some(shares);
            }
            path if path.starts_with("shareWith/") && !creating => {
                let principal = principal_of(&path["shareWith/".len()..])?;
                let access = match value {
                    Value::Null => None,
                    rights => Some(share_access(rights)?),
                };
                out.share_patches.push((principal, access));
            }
            "id" | "isDefault" | "myRights" if creating => {
                return Err(bad("set by the server"));
            }
            _ => return Err(bad("unknown or read-only property")),
        }
    }
    if creating && !matches!(out.change.name, Some(Some(_))) {
        return Err(set_error(
            "invalidProperties",
            "name is required",
            &["name"],
        ));
    }
    if out.share_replace.is_some() && !out.share_patches.is_empty() {
        return Err(set_error(
            "invalidPatch",
            "shareWith is both replaced and patched",
            &[],
        ));
    }
    Ok(out)
}

async fn apply_shares(
    ctx: &Ctx<'_>,
    view: &BookView,
    fields: &Fields,
) -> Result<Result<(), Value>, MethodError> {
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();
    let mut wanted: Vec<(AccountId, Option<ShareAccess>)> = fields.share_patches.clone();
    if let Some(all) = &fields.share_replace {
        for share in &view.shares {
            if !all.iter().any(|(grantee, _)| *grantee == share.grantee) {
                wanted.push((share.grantee, None));
            }
        }
        wanted.extend(all.iter().map(|(g, a)| (*g, Some(*a))));
    }
    let mut grantees: Vec<AccountId> = view.shares.iter().map(|s| s.grantee).collect();
    for (grantee, access) in &wanted {
        match access {
            Some(_) if !grantees.contains(grantee) => grantees.push(*grantee),
            Some(_) => {}
            None => grantees.retain(|g| g != grantee),
        }
    }
    if grantees.len() > MAX_SHARES {
        return Ok(Err(set_error(
            "invalidProperties",
            "at most 100 shares",
            &["shareWith"],
        )));
    }
    for (grantee, access) in wanted {
        let result = match access {
            Some(access) => contacts.share(&actor, view.id, grantee, access).await,
            None => contacts.unshare(&actor, view.id, grantee).await,
        };
        if let Err(error) = result {
            return Ok(Err(set_failure(error, "shareWith")?));
        }
    }
    Ok(Ok(()))
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, true)?;
    let old_state = state(ctx, account, KIND_BOOK).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    let remove_cards = opt_bool(args, "onDestroyRemoveContents")?;
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many objects in one AddressBook/set",
        ));
    }
    let owner = match account {
        ContactsAccount::Directory(_) => {
            return Ok(directory_refusal(
                &account, &old_state, create, update, destroy,
            ));
        }
        ContactsAccount::Own(owner) | ContactsAccount::Shared(owner) => owner,
    };
    let own = matches!(account, ContactsAccount::Own(_));
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (key, object) in create {
        if !own {
            not_created.insert(
                key,
                set_error(
                    "forbidden",
                    "address books are created in your own account",
                    &[],
                ),
            );
            continue;
        }
        let fields = match fields(&object, true, true) {
            Ok(fields) => fields,
            Err(error) => {
                not_created.insert(key, error);
                continue;
            }
        };
        let change = fields.change.clone();
        let new = NewBook {
            name: change.name.flatten().unwrap_or_default(),
            description: change.description.flatten(),
            sort_order: change.sort_order.unwrap_or(0),
            slug: None,
        };
        let view = match contacts.create_book(&actor, new).await {
            Ok(view) => view,
            Err(error) => {
                not_created.insert(key, set_failure(error, "name")?);
                continue;
            }
        };
        if let Err(error) = apply_shares(ctx, &view, &fields).await? {
            not_created.insert(key, error);
            let _ = contacts.destroy_book(&actor, view.id, true).await;
            continue;
        }
        let view = contacts.book(&actor, owner.id, view.id).await?;
        ctx.record_created(&key, &ids::address_book(view.id));
        created.insert(
            key,
            json!({
                "id": ids::address_book(view.id),
                "isDefault": view.is_default,
                "isSubscribed": true,
                "shareWith": share_with(&view),
                "myRights": rights(view.access, view.is_default),
            }),
        );
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        let Some(number) = ids::parse_address_book(&resolved) else {
            not_updated.insert(id, set_error("notFound", "no such address book", &[]));
            continue;
        };
        let view = match contacts.book(&actor, owner.id, number).await {
            Ok(view) => view,
            Err(ContactsError::NotFound) => {
                not_updated.insert(id, set_error("notFound", "no such address book", &[]));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let fields = match fields(&patch, view.access == Access::Owner, false) {
            Ok(fields) => fields,
            Err(error) => {
                not_updated.insert(id, error);
                continue;
            }
        };
        if fields.change != BookChange::default()
            && let Err(error) = contacts
                .update_book(&actor, owner.id, number, fields.change.clone())
                .await
        {
            not_updated.insert(id, set_failure(error, "name")?);
            continue;
        }
        let sharing = fields.share_replace.is_some() || !fields.share_patches.is_empty();
        if sharing && let Err(error) = apply_shares(ctx, &view, &fields).await? {
            not_updated.insert(id, error);
            continue;
        }
        let answer = if sharing {
            let view = contacts.book(&actor, owner.id, number).await?;
            json!({ "shareWith": share_with(&view) })
        } else {
            Value::Null
        };
        updated.insert(id, answer);
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let Some(number) = ids::parse_address_book(&id) else {
            not_destroyed.insert(id, set_error("notFound", "no such address book", &[]));
            continue;
        };
        if !own {
            let error = match contacts.book(&actor, owner.id, number).await {
                Ok(_) => set_error(
                    "forbidden",
                    "remove a shared address book with isSubscribed: false",
                    &[],
                ),
                Err(_) => set_error("notFound", "no such address book", &[]),
            };
            not_destroyed.insert(id, error);
            continue;
        }
        match contacts.destroy_book(&actor, number, remove_cards).await {
            Ok(()) => destroyed.push(json!(id)),
            Err(error) => {
                not_destroyed.insert(id, set_failure(error, "id")?);
            }
        }
    }

    if let Some(default) = args.get("onSuccessSetIsDefault").and_then(Value::as_str)
        && own
    {
        let resolved = ctx.resolve_id(default).unwrap_or_default();
        if let Some(number) = ids::parse_address_book(&resolved) {
            contacts.set_default_book(&actor, number).await?;
        }
    }

    Ok(json!({
        "accountId": account.id(),
        "oldState": old_state,
        "newState": state(ctx, account, KIND_BOOK).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

/// Every `*/set` in the directory account is `forbidden` (section 5.6).
pub(crate) fn directory_refusal(
    account: &ContactsAccount<'_>,
    state: &str,
    create: Map<String, Value>,
    update: Map<String, Value>,
    destroy: Vec<String>,
) -> Value {
    let refuse = || set_error("forbidden", "the directory is read-only", &[]);
    let refused = |keys: Vec<String>| -> Value {
        null_if_empty(keys.into_iter().map(|k| (k, refuse())).collect())
    };
    json!({
        "accountId": account.id(),
        "oldState": state,
        "newState": state,
        "created": null,
        "updated": null,
        "destroyed": null,
        "notCreated": refused(create.into_iter().map(|(k, _)| k).collect()),
        "notUpdated": refused(update.into_iter().map(|(k, _)| k).collect()),
        "notDestroyed": refused(destroy),
    })
}
