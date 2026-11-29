//! `PeerKey/get`, `PeerKey/query` and `PeerKey/set` (docs/crypto.md
//! section 5.4): public keys of correspondents that the account keeps.

use crate::crypto_api::{AutocryptState, CryptoError, KeyKind, PeerKey, PeerSource, PreferEncrypt};
use crate::crypto_key::{
    chain_json, date, info_fields, kind_name, method_error, parse_chain, parse_kind,
    parse_public_key, public_key_text, set_error_of, state, too_many,
};
use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, into_map, null_if_empty, opt_bool,
    opt_ids, opt_int, opt_object, opt_uint, properties, select, set_error, unix_now,
};
use rp_core::normalize_address;
use serde_json::{Map, Value, json};

pub(crate) const KIND_PEER_KEY: &str = rp_crypto::KIND_CRYPTO_PEER_KEY;

const PEER_PROPERTIES: &[&str] = &[
    "id",
    "type",
    "email",
    "fingerprint",
    "publicKey",
    "chain",
    "source",
    "verified",
    "userIds",
    "algorithm",
    "version",
    "createdAt",
    "expiresAt",
    "revokedAt",
    "status",
    "canEncrypt",
    "canSign",
    "autocrypt",
    "firstSeenAt",
    "lastSeenAt",
];

const CREATE_PROPERTIES: &[&str] = &["type", "email", "publicKey", "chain", "source", "verified"];

/// Most ids one query answers.
const MAX_QUERY_LIMIT: u64 = 256;

pub(crate) fn source_name(source: PeerSource) -> &'static str {
    match source {
        PeerSource::Import => "import",
        PeerSource::Autocrypt => "autocrypt",
        PeerSource::Smime => "smime",
        PeerSource::Lookup => "lookup",
    }
}

pub(crate) fn autocrypt_json(state: Option<&AutocryptState>) -> Value {
    match state {
        None => Value::Null,
        Some(state) => json!({
            "lastSeen": rp_mime::timestamp_rfc3339(state.last_seen),
            "autocryptTimestamp": rp_mime::timestamp_rfc3339(state.autocrypt_timestamp),
            "preferEncrypt": match state.prefer_encrypt {
                PreferEncrypt::Mutual => "mutual",
                PreferEncrypt::NoPreference => "nopreference",
            },
        }),
    }
}

/// What the server set or defaulted, as `created` answers it.
fn server_set(key: &PeerKey, now: i64) -> Map<String, Value> {
    let mut object = into_map(json!({
        "id": ids::peer_key(key.id),
        "fingerprint": key.fingerprint,
        "source": source_name(key.source),
        "verified": key.verified,
        "autocrypt": autocrypt_json(key.autocrypt.as_ref()),
        "firstSeenAt": date(Some(key.first_seen_at)),
        "lastSeenAt": date(Some(key.last_seen_at)),
    }));
    info_fields(&mut object, &key.info, now);
    object
}

fn peer_object(key: &PeerKey, now: i64) -> Map<String, Value> {
    let mut object = server_set(key, now);
    object.insert("type".into(), json!(kind_name(key.kind)));
    object.insert("email".into(), json!(key.address));
    object.insert(
        "publicKey".into(),
        json!(public_key_text(key.kind, &key.public)),
    );
    object.insert("chain".into(), chain_json(&key.chain));
    object
}

async fn all(ctx: &Ctx<'_>) -> Result<Vec<PeerKey>, MethodError> {
    ctx.crypto()
        .peer_keys(ctx.account, None)
        .await
        .map_err(method_error)
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", PEER_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = state(ctx, KIND_PEER_KEY).await?;
    let keys = all(ctx).await?;
    let now = unix_now();
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => {
            for key in &keys {
                list.push(select(peer_object(key, now), wanted.as_deref()));
            }
        }
        Some(ids) => {
            for id in ids {
                match ids::parse_peer_key(&id).and_then(|n| keys.iter().find(|k| k.id == n)) {
                    Some(key) => list.push(select(peer_object(key, now), wanted.as_deref())),
                    None => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

struct Query {
    email: Option<String>,
    text: Option<String>,
}

fn parse_query_filter(args: &Args) -> Result<Query, MethodError> {
    let filter = match args.get("filter") {
        None | Some(Value::Null) => {
            return Ok(Query {
                email: None,
                text: None,
            });
        }
        Some(Value::Object(filter)) => filter,
        Some(_) => return Err(MethodError::invalid("filter must be an object")),
    };
    if let Some(key) = filter
        .keys()
        .find(|k| !["email", "text"].contains(&k.as_str()))
    {
        return Err(MethodError::new(
            "unsupportedFilter",
            format!("{key} is not supported"),
        ));
    }
    let string = |key: &str| match filter.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.to_lowercase())),
        Some(_) => Err(MethodError::invalid(format!("{key} must be a string"))),
    };
    Ok(Query {
        email: string("email")?,
        text: string("text")?,
    })
}

#[derive(Clone, Copy)]
enum Sort {
    Email,
    LastSeen,
}

fn parse_sort(args: &Args) -> Result<Vec<(Sort, bool)>, MethodError> {
    let sort = match args.get("sort") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(sort)) => sort,
        Some(_) => return Err(MethodError::invalid("sort must be an array")),
    };
    sort.iter()
        .map(|comparator| {
            let unsupported = || MethodError::new("unsupportedSort", "sort by email or lastSeenAt");
            let comparator = comparator.as_object().ok_or_else(unsupported)?;
            if comparator
                .keys()
                .any(|k| !["property", "isAscending"].contains(&k.as_str()))
            {
                return Err(unsupported());
            }
            let property = match comparator.get("property").and_then(Value::as_str) {
                Some("email") => Sort::Email,
                Some("lastSeenAt") => Sort::LastSeen,
                _ => return Err(unsupported()),
            };
            let ascending = match comparator.get("isAscending") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(value)) => *value,
                Some(_) => return Err(MethodError::invalid("isAscending must be a boolean")),
            };
            Ok((property, ascending))
        })
        .collect()
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let filter = parse_query_filter(args)?;
    let sort = parse_sort(args)?;
    let position = opt_int(args, "position")?.unwrap_or(0);
    let requested_limit = opt_uint(args, "limit")?;
    let limit = requested_limit.map_or(MAX_QUERY_LIMIT, |n| n.min(MAX_QUERY_LIMIT));
    let calculate_total = opt_bool(args, "calculateTotal")?;
    if args.get("anchor").is_some_and(|a| !a.is_null()) {
        return Err(MethodError::new(
            "unsupportedFilter",
            "anchor is not supported here",
        ));
    }
    let state = state(ctx, KIND_PEER_KEY).await?;
    let mut keys = all(ctx).await?;
    keys.retain(|key| {
        filter
            .email
            .as_ref()
            .is_none_or(|email| key.address == *email)
            && filter.text.as_ref().is_none_or(|text| {
                key.address.contains(text.as_str())
                    || key
                        .info
                        .user_ids
                        .iter()
                        .any(|uid| uid.to_lowercase().contains(text.as_str()))
            })
    });
    // Stable: ties keep the store's order, then the id breaks them.
    keys.sort_by_key(|key| key.id);
    for (property, ascending) in sort.iter().rev() {
        keys.sort_by(|a, b| {
            let order = match property {
                Sort::Email => a.address.cmp(&b.address),
                Sort::LastSeen => a.last_seen_at.cmp(&b.last_seen_at),
            };
            if *ascending { order } else { order.reverse() }
        });
    }
    let total = keys.len() as i64;
    let start = if position < 0 {
        total.saturating_add(position).max(0)
    } else {
        position
    };
    let from = start.min(total) as usize;
    let to = start.saturating_add(limit as i64).min(total) as usize;
    let page: Vec<String> = keys[from..to].iter().map(|k| ids::peer_key(k.id)).collect();
    let mut response = json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": state,
        "canCalculateChanges": false,
        "position": start,
        "ids": page,
    });
    if calculate_total {
        response["total"] = json!(total);
    }
    if requested_limit != Some(limit) {
        response["limit"] = json!(limit);
    }
    Ok(response)
}

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

struct NewPeer {
    kind: KeyKind,
    email: String,
    public: Vec<u8>,
    chain: Vec<Vec<u8>>,
    source: PeerSource,
    verified: bool,
}

fn parse_create(object: &Value) -> Result<NewPeer, Value> {
    let Value::Object(object) = object else {
        return Err(set_error(
            "invalidProperties",
            "a PeerKey must be an object",
            &[],
        ));
    };
    let unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !CREATE_PROPERTIES.contains(key))
        .collect();
    if !unknown.is_empty() {
        return Err(set_error(
            "invalidProperties",
            "these properties cannot be set",
            &unknown,
        ));
    }
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .and_then(parse_kind)
        .ok_or_else(|| invalid("type", "type is openpgp or smime"))?;
    let email = object
        .get("email")
        .and_then(Value::as_str)
        .map(normalize_address)
        .filter(|email| rp_mail::valid_address(email))
        .ok_or_else(|| invalid("email", "email must be an address"))?;
    let public = object
        .get("publicKey")
        .and_then(parse_public_key)
        .ok_or_else(|| invalid("publicKey", "publicKey is required: armor or base64"))?;
    let chain = parse_chain(object.get("chain"))
        .ok_or_else(|| invalid("chain", "chain is a list of base64 certificates"))?;
    // Autocrypt keys are collected by the server only (section 4.6).
    let source = match object.get("source") {
        None | Some(Value::Null) => PeerSource::Import,
        Some(Value::String(source)) => match source.as_str() {
            "import" => PeerSource::Import,
            "smime" => PeerSource::Smime,
            "lookup" => PeerSource::Lookup,
            _ => return Err(invalid("source", "source is import, smime or lookup")),
        },
        Some(_) => return Err(invalid("source", "source is import, smime or lookup")),
    };
    let verified = match object.get("verified") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(verified)) => *verified,
        Some(_) => return Err(invalid("verified", "verified must be a boolean")),
    };
    Ok(NewPeer {
        kind,
        email,
        public,
        chain,
        source,
        verified,
    })
}

/// `verified` is the only property a patch may change; others may be sent
/// back as they are.
fn parse_update(key: &PeerKey, patch: &Value) -> Result<Option<bool>, Value> {
    let Value::Object(patch) = patch else {
        return Err(set_error("invalidPatch", "a patch must be an object", &[]));
    };
    let mut verified = None;
    for (name, value) in patch {
        match name.as_str() {
            "verified" => match value {
                Value::Bool(value) => verified = Some(*value),
                _ => return Err(invalid("verified", "verified must be a boolean")),
            },
            "id" if *value == json!(ids::peer_key(key.id)) => {}
            "email" if *value == json!(key.address) => {}
            "type" if *value == json!(kind_name(key.kind)) => {}
            _ => return Err(invalid(name, "only verified can change")),
        }
    }
    Ok(verified)
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let crypto = ctx.crypto();
    let old_state = state(ctx, KIND_PEER_KEY).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    too_many(create.len() + update.len() + destroy.len(), "PeerKey/set")?;
    let now = unix_now();

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (creation_id, object) in create {
        let new = match parse_create(&object) {
            Ok(new) => new,
            Err(error) => {
                not_created.insert(creation_id, error);
                continue;
            }
        };
        let result = crypto
            .add_peer_key(
                ctx.account,
                new.kind,
                &new.email,
                new.public,
                new.chain,
                new.source,
                new.verified,
            )
            .await;
        match result {
            Ok(key) => {
                ctx.record_created(&creation_id, &ids::peer_key(key.id));
                created.insert(creation_id, Value::Object(server_set(&key, now)));
            }
            Err(error) => {
                not_created.insert(
                    creation_id,
                    set_error_of(error, "publicKey", ids::peer_key)?,
                );
            }
        }
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    if !update.is_empty() {
        let keys = all(ctx).await?;
        for (id, patch) in update {
            let found = ctx
                .resolve_id(&id)
                .and_then(|id| ids::parse_peer_key(&id))
                .and_then(|n| keys.iter().find(|k| k.id == n));
            let Some(key) = found else {
                not_updated.insert(id, set_error("notFound", "no such key", &[]));
                continue;
            };
            match parse_update(key, &patch) {
                Ok(None) => {
                    updated.insert(id, Value::Null);
                }
                Ok(Some(verified)) => {
                    match crypto
                        .set_peer_verified(ctx.account, key.id, verified)
                        .await
                    {
                        Ok(_) => {
                            updated.insert(id, Value::Null);
                        }
                        Err(CryptoError::NotFound) => {
                            not_updated.insert(id, set_error("notFound", "no such key", &[]));
                        }
                        Err(error) => {
                            not_updated.insert(id, set_error_of(error, "verified", ids::peer_key)?);
                        }
                    }
                }
                Err(error) => {
                    not_updated.insert(id, error);
                }
            }
        }
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let Some(n) = ctx.resolve_id(&id).and_then(|id| ids::parse_peer_key(&id)) else {
            not_destroyed.insert(id, set_error("notFound", "no such key", &[]));
            continue;
        };
        match crypto.remove_peer_key(ctx.account, n).await {
            Ok(()) => destroyed.push(id),
            Err(error) => {
                not_destroyed.insert(id, set_error_of(error, "id", ids::peer_key)?);
            }
        }
    }

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx, KIND_PEER_KEY).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}
