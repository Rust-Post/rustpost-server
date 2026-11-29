//! `ContactKey/get` (docs/contacts.md sections 3.5 and 5.7): the public
//! keys the user's contacts and the directory hold for some addresses. The
//! crypto design consumes this; contacts never parses or ranks keys.

use crate::ids;
use crate::request::{Args, Ctx, MethodError, MethodResult};
use base64::Engine;
use rp_contacts::{KeySource, MAX_KEY_ADDRESSES};
use rp_vcard::BinaryData;
use serde_json::{Map, Value, json};

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let addresses: Vec<String> = match args.get("addresses") {
        Some(Value::Array(list)) if (1..=MAX_KEY_ADDRESSES).contains(&list.len()) => list
            .iter()
            .map(|a| {
                a.as_str()
                    .map(rp_core::normalize_address)
                    .ok_or_else(|| MethodError::invalid("addresses must be strings"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(MethodError::invalid("addresses is 1 to 100 addresses")),
    };
    let found = ctx
        .contacts()
        .keys_for(&ctx.contacts_actor(), &addresses)
        .await?;
    let own = ctx.account.id.to_string();
    let mut list = Map::new();
    for entry in found {
        let keys: Vec<Value> = entry
            .keys
            .iter()
            .map(|key| {
                let (source, account, contact) = match &key.source {
                    KeySource::Personal { card, .. } => ("personal", own.clone(), ids::card(*card)),
                    KeySource::Shared { owner, card, .. } => {
                        ("shared", owner.to_string(), ids::card(*card))
                    }
                    KeySource::Directory { entry } => (
                        "directory",
                        ids::directory_account(ctx.account.org_id),
                        ids::directory_card(*entry),
                    ),
                };
                let (data, uri) = match &key.data {
                    BinaryData::Inline(bytes) => (
                        Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                        None,
                    ),
                    BinaryData::Uri(uri) => (None, Some(uri.clone())),
                };
                json!({
                    "source": source,
                    "accountId": account,
                    "contactId": contact,
                    "mediaType": key.media_type,
                    "data": data,
                    "uri": uri,
                })
            })
            .collect();
        list.insert(entry.address, Value::Array(keys));
    }
    // Every address asked for is answered, found or not.
    for address in addresses {
        list.entry(address).or_insert_with(|| json!([]));
    }
    Ok(json!({ "accountId": own, "list": list }))
}
