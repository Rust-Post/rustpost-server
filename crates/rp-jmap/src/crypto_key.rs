//! `CryptoKey/get` and `CryptoKey/set` (docs/crypto.md section 5.3): the
//! account's own OpenPGP keys and S/MIME certificates, and the helpers the
//! other crypto methods share (key fields, armor, the error mapping of
//! section 5.9).

use crate::crypto_api::{
    CryptoError, KeyChange, KeyError, KeyInfo, KeyKind, KeyStatus, NewKey, OwnKey, Refusal,
    SecretBundle, SecretFormat,
};
use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, into_map, null_if_empty, opt_ids,
    opt_object, properties, select, set_error, unix_now,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

pub(crate) const KIND_KEY: &str = "crypto_key";

/// Limits announced in the session (docs/crypto.md section 2.4).
pub(crate) const MAX_KEYS: u64 = 20;
pub(crate) const MAX_KEY_SIZE: u64 = 256 * 1024;
pub(crate) const MAX_PEER_KEYS: u64 = 5000;
pub(crate) const MAX_LOOKUP_ADDRESSES: usize = 50;
const MAX_LABEL_CHARS: usize = 100;

const KEY_PROPERTIES: &[&str] = &[
    "id",
    "type",
    "fingerprint",
    "publicKey",
    "chain",
    "secretKey",
    "hasSecretKeyOnServer",
    "addresses",
    "userIds",
    "algorithm",
    "version",
    "createdAt",
    "expiresAt",
    "revokedAt",
    "status",
    "canEncrypt",
    "canSign",
    "isDefault",
    "publish",
    "label",
];

const CREATE_PROPERTIES: &[&str] = &[
    "type",
    "publicKey",
    "chain",
    "secretKey",
    "isDefault",
    "publish",
    "label",
];
const UPDATE_PROPERTIES: &[&str] = &["publicKey", "secretKey", "isDefault", "publish", "label"];

// --- shared helpers -------------------------------------------------------

pub(crate) fn kind_name(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::OpenPgp => "openpgp",
        KeyKind::Smime => "smime",
    }
}

pub(crate) fn parse_kind(value: &str) -> Option<KeyKind> {
    match value {
        "openpgp" => Some(KeyKind::OpenPgp),
        "smime" => Some(KeyKind::Smime),
        _ => None,
    }
}

pub(crate) fn status_name(status: KeyStatus) -> &'static str {
    match status {
        KeyStatus::Active => "active",
        KeyStatus::Expired => "expired",
        KeyStatus::Revoked => "revoked",
    }
}

pub(crate) fn date(seconds: Option<i64>) -> Value {
    seconds.map_or(Value::Null, |s| json!(rp_mime::timestamp_rfc3339(s)))
}

/// RFC 9580 §6.2 ASCII armor of a binary transferable public key, without
/// the optional CRC24 line, as OpenPGP.js and the design's examples write
/// it.
pub(crate) fn armor(public: &[u8]) -> String {
    let encoded = STANDARD.encode(public);
    let mut out = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END PGP PUBLIC KEY BLOCK-----\n");
    out
}

/// `publicKey` as the webmail reads it: armored for OpenPGP, base64 DER for
/// S/MIME.
pub(crate) fn public_key_text(kind: KeyKind, public: &[u8]) -> String {
    match kind {
        KeyKind::OpenPgp => armor(public),
        KeyKind::Smime => STANDARD.encode(public),
    }
}

pub(crate) fn chain_json(chain: &[Vec<u8>]) -> Value {
    chain
        .iter()
        .map(|der| json!(STANDARD.encode(der)))
        .collect::<Vec<_>>()
        .into()
}

/// Base64 as clients write it: line breaks and other white space allowed.
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(compact).ok()
}

/// `publicKey` from the client: armor or PEM passes as it is (rp-crypto
/// reads both); anything else is base64 of the binary form.
pub(crate) fn parse_public_key(value: &Value) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    if text.trim_start().starts_with("-----BEGIN ") {
        Some(text.as_bytes().to_vec())
    } else {
        decode_base64(text).filter(|bytes| !bytes.is_empty())
    }
}

pub(crate) fn parse_chain(value: Option<&Value>) -> Option<Vec<Vec<u8>>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().and_then(decode_base64))
            .collect(),
        Some(_) => None,
    }
}

/// The fields every key object shares, read from what rp-crypto inspected.
pub(crate) fn info_fields(object: &mut Map<String, Value>, info: &KeyInfo, now: i64) {
    object.insert("userIds".into(), json!(info.user_ids));
    object.insert("algorithm".into(), json!(info.algorithm));
    object.insert("version".into(), json!(info.version));
    object.insert("createdAt".into(), date(Some(info.created_at)));
    object.insert("expiresAt".into(), date(info.expires_at));
    object.insert("revokedAt".into(), date(info.revoked_at));
    object.insert("status".into(), json!(status_name(info.status(now))));
    object.insert("canEncrypt".into(), json!(info.can_encrypt));
    object.insert("canSign".into(), json!(info.can_sign));
}

/// The stable `description` code of a refusal (section 5.9).
pub(crate) fn refusal_code(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::TooManyKeys => "crypto.tooManyKeys",
        Refusal::TooLarge => "crypto.tooLarge",
        Refusal::NoOwnAddress => "crypto.noOwnAddress",
        Refusal::SecretPacketInPublic => "crypto.secretInPublic",
        Refusal::UnprotectedSecret => "crypto.unprotectedSecret",
        Refusal::FingerprintMismatch => "crypto.fingerprintMismatch",
        Refusal::AlreadyExists { .. } => "crypto.alreadyExists",
        Refusal::EscrowDisabled => "crypto.escrowDisabled",
        Refusal::CannotEncrypt => "crypto.cannotEncrypt",
        Refusal::NotEmailCert => "crypto.notEmailCert",
        Refusal::TooManyPeerKeys => "crypto.tooManyPeerKeys",
        Refusal::KeyserverDisabled => "crypto.keyserverDisabled",
        Refusal::LookupDisabled => "crypto.lookupDisabled",
    }
}

/// A crypto error as the `SetError` of one object (section 5.9), or a
/// failure of the whole method. `property` is the one the error is about
/// when it is an `invalidProperties`; `existing` makes the id of an
/// `alreadyExists` key.
pub(crate) fn set_error_of(
    error: CryptoError,
    property: &str,
    existing: fn(i64) -> String,
) -> Result<Value, MethodError> {
    Ok(match error {
        CryptoError::NotFound => set_error("notFound", "no such key", &[]),
        CryptoError::Forbidden => set_error("forbidden", "crypto.forbidden", &[]),
        CryptoError::Invalid(error) => {
            let property = match error {
                KeyError::UnprotectedSecret => "secretKey",
                KeyError::NoUserIdForAddress => "email",
                _ => property,
            };
            set_error("invalidProperties", error.code(), &[property])
        }
        CryptoError::Refused(refusal) => {
            let code = refusal_code(&refusal);
            match refusal {
                Refusal::EscrowDisabled | Refusal::KeyserverDisabled | Refusal::LookupDisabled => {
                    set_error("forbidden", code, &[])
                }
                Refusal::AlreadyExists { existing: id } => {
                    let mut error = set_error("alreadyExists", code, &[]);
                    error["existingId"] = json!(existing(id));
                    error
                }
                Refusal::TooLarge => set_error("tooLarge", code, &[property]),
                Refusal::TooManyKeys | Refusal::TooManyPeerKeys => {
                    set_error("overQuota", code, &[])
                }
                Refusal::UnprotectedSecret => set_error("invalidProperties", code, &["secretKey"]),
                Refusal::NoOwnAddress
                | Refusal::SecretPacketInPublic
                | Refusal::FingerprintMismatch
                | Refusal::CannotEncrypt
                | Refusal::NotEmailCert => set_error("invalidProperties", code, &[property]),
            }
        }
        CryptoError::Store(_) | CryptoError::Mail(_) => return Err(method_error(error)),
    })
}

/// A crypto error that fails the whole method call.
pub(crate) fn method_error(error: CryptoError) -> MethodError {
    match error {
        CryptoError::Refused(refusal) => match refusal {
            Refusal::EscrowDisabled | Refusal::KeyserverDisabled | Refusal::LookupDisabled => {
                MethodError::new("forbidden", refusal_code(&refusal))
            }
            other => MethodError::invalid(refusal_code(&other)),
        },
        CryptoError::Forbidden => MethodError::new("forbidden", "crypto.forbidden"),
        CryptoError::Invalid(error) => MethodError::invalid(error.code()),
        CryptoError::NotFound => MethodError::invalid("not found"),
        CryptoError::Store(error) => {
            tracing::error!(%error, "jmap crypto method failed");
            MethodError::new("serverFail", "internal server error")
        }
        CryptoError::Mail(error) => error.into(),
    }
}

pub(crate) async fn state(ctx: &Ctx<'_>, kind: &str) -> Result<String, MethodError> {
    Ok(ctx.mail.state(ctx.account.id, kind).await?.to_string())
}

pub(crate) fn too_many(args_len: usize, method: &str) -> Result<(), MethodError> {
    if args_len > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("at most {} objects per {method}", crate::MAX_OBJECTS_IN_SET),
        ));
    }
    Ok(())
}

// --- CryptoKey --------------------------------------------------------------

/// Every property but `publicKey`, `chain`, `type` and `secretKey`: what the
/// server sets or defaults, as `created` and `updated` answer it.
fn server_set(key: &OwnKey, now: i64) -> Map<String, Value> {
    let mut object = into_map(json!({
        "id": ids::crypto_key(key.id),
        "fingerprint": key.fingerprint,
        "hasSecretKeyOnServer": key.has_secret,
        "addresses": key.addresses,
        "isDefault": key.is_default,
        "publish": key.publish,
        "label": key.label,
    }));
    info_fields(&mut object, &key.info, now);
    object
}

fn key_object(key: &OwnKey, now: i64) -> Map<String, Value> {
    let mut object = server_set(key, now);
    object.insert("type".into(), json!(kind_name(key.kind)));
    object.insert(
        "publicKey".into(),
        json!(public_key_text(key.kind, &key.public)),
    );
    object.insert("chain".into(), chain_json(&key.chain));
    object
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let crypto = ctx.crypto();
    let wanted = properties(args, "properties", KEY_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = state(ctx, KIND_KEY).await?;
    let keys = crypto.keys(ctx.account).await.map_err(method_error)?;
    let (found, not_found): (Vec<&OwnKey>, Vec<String>) = match ids {
        None => (keys.iter().collect(), Vec::new()),
        Some(ids) => {
            let mut found = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                match ids::parse_crypto_key(&id).and_then(|n| keys.iter().find(|k| k.id == n)) {
                    Some(key) => found.push(key),
                    None => not_found.push(id),
                }
            }
            (found, not_found)
        }
    };
    // The escrow leaves the server only when asked for by name.
    let with_secret = wanted
        .as_deref()
        .is_some_and(|w| w.iter().any(|p| p == "secretKey"));
    let default: Vec<String> = KEY_PROPERTIES
        .iter()
        .filter(|p| **p != "secretKey")
        .map(|p| (*p).to_owned())
        .collect();
    let wanted = wanted.unwrap_or(default);
    let now = unix_now();
    let mut list = Vec::with_capacity(found.len());
    for key in found {
        let mut object = key_object(key, now);
        if with_secret {
            let secret = crypto
                .secret(ctx.account, key.id)
                .await
                .map_err(method_error)?;
            object.insert(
                "secretKey".into(),
                secret.map_or(Value::Null, |s| json!(STANDARD.encode(s.data))),
            );
        }
        list.push(select(object, Some(&wanted)));
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

fn unknown_keys(object: &Map<String, Value>, allowed: &[&str]) -> Result<(), Value> {
    let unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(set_error(
            "invalidProperties",
            "these properties cannot be set",
            &unknown,
        ))
    }
}

fn opt_flag(object: &Map<String, Value>, key: &str) -> Result<Option<bool>, Value> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(invalid(key, format!("{key} must be a boolean"))),
    }
}

fn opt_label(object: &Map<String, Value>) -> Result<Option<String>, Value> {
    match object.get("label") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(String::new())),
        Some(Value::String(label))
            if label.chars().count() <= MAX_LABEL_CHARS && !label.chars().any(char::is_control) =>
        {
            Ok(Some(label.clone()))
        }
        Some(_) => Err(invalid(
            "label",
            format!("label is a string of at most {MAX_LABEL_CHARS} characters"),
        )),
    }
}

/// `secretKey`: absent, `null` (no escrow, or remove it) or base64.
fn opt_secret(
    object: &Map<String, Value>,
    kind: KeyKind,
) -> Result<Option<Option<SecretBundle>>, Value> {
    let format = match kind {
        KeyKind::OpenPgp => SecretFormat::OpenPgpTsk,
        KeyKind::Smime => SecretFormat::Pkcs12,
    };
    match object.get("secretKey") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(text)) => match decode_base64(text).filter(|d| !d.is_empty()) {
            Some(data) => Ok(Some(Some(SecretBundle { format, data }))),
            None => Err(invalid("secretKey", "secretKey must be base64")),
        },
        Some(_) => Err(invalid("secretKey", "secretKey must be base64 or null")),
    }
}

fn parse_create(object: &Value) -> Result<NewKey, Value> {
    let Value::Object(object) = object else {
        return Err(set_error(
            "invalidProperties",
            "a CryptoKey must be an object",
            &[],
        ));
    };
    unknown_keys(object, CREATE_PROPERTIES)?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .and_then(parse_kind)
        .ok_or_else(|| invalid("type", "type is openpgp or smime"))?;
    let public = object
        .get("publicKey")
        .and_then(parse_public_key)
        .ok_or_else(|| invalid("publicKey", "publicKey is required: armor or base64"))?;
    let chain = parse_chain(object.get("chain"))
        .ok_or_else(|| invalid("chain", "chain is a list of base64 certificates"))?;
    if kind == KeyKind::OpenPgp && !chain.is_empty() {
        return Err(invalid("chain", "OpenPGP keys have no chain"));
    }
    Ok(NewKey {
        kind,
        public,
        chain,
        secret: opt_secret(object, kind)?.flatten(),
        publish: opt_flag(object, "publish")?.unwrap_or(true),
        is_default: opt_flag(object, "isDefault")?.unwrap_or(false),
        label: opt_label(object)?.unwrap_or_default(),
    })
}

fn parse_update(key: &OwnKey, patch: &Value) -> Result<KeyChange, Value> {
    let Value::Object(patch) = patch else {
        return Err(set_error("invalidPatch", "a patch must be an object", &[]));
    };
    // Server-set and immutable properties may be sent back unchanged.
    let mut patch = patch.clone();
    if let Some(kind) = patch.remove("type")
        && kind != json!(kind_name(key.kind))
    {
        return Err(invalid("type", "type cannot change"));
    }
    if let Some(id) = patch.remove("id")
        && id != json!(ids::crypto_key(key.id))
    {
        return Err(invalid("id", "id cannot change"));
    }
    unknown_keys(&patch, UPDATE_PROPERTIES)?;
    let public = match patch.get("publicKey") {
        None => None,
        Some(value) => Some(
            parse_public_key(value)
                .ok_or_else(|| invalid("publicKey", "publicKey must be armor or base64"))?,
        ),
    };
    Ok(KeyChange {
        public,
        secret: opt_secret(&patch, key.kind)?,
        publish: opt_flag(&patch, "publish")?,
        is_default: opt_flag(&patch, "isDefault")?,
        label: opt_label(&patch)?,
    })
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let crypto = ctx.crypto();
    let old_state = state(ctx, KIND_KEY).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    too_many(create.len() + update.len() + destroy.len(), "CryptoKey/set")?;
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
        // On create a fingerprint mismatch can only be the escrow's.
        let property = if new.secret.is_some() {
            "secretKey"
        } else {
            "publicKey"
        };
        match crypto.add_key(ctx.account, new).await {
            Ok(key) => {
                let id = ids::crypto_key(key.id);
                ctx.record_created(&creation_id, &id);
                created.insert(creation_id, Value::Object(server_set(&key, now)));
            }
            Err(CryptoError::Refused(Refusal::FingerprintMismatch)) => {
                let code = refusal_code(&Refusal::FingerprintMismatch);
                not_created.insert(
                    creation_id,
                    set_error("invalidProperties", code, &[property]),
                );
            }
            Err(error) => {
                not_created.insert(
                    creation_id,
                    set_error_of(error, "publicKey", ids::crypto_key)?,
                );
            }
        }
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    if !update.is_empty() {
        let keys = crypto.keys(ctx.account).await.map_err(method_error)?;
        for (id, patch) in update {
            let found = ctx
                .resolve_id(&id)
                .and_then(|id| ids::parse_crypto_key(&id))
                .and_then(|n| keys.iter().find(|k| k.id == n));
            let Some(key) = found else {
                not_updated.insert(id, set_error("notFound", "no such key", &[]));
                continue;
            };
            let change = match parse_update(key, &patch) {
                Ok(change) => change,
                Err(error) => {
                    not_updated.insert(id, error);
                    continue;
                }
            };
            let property = if change.public.is_some() {
                "publicKey"
            } else {
                "secretKey"
            };
            match crypto.update_key(ctx.account, key.id, change).await {
                Ok(key) => {
                    updated.insert(id, Value::Object(server_set(&key, now)));
                }
                Err(error) => {
                    not_updated.insert(id, set_error_of(error, property, ids::crypto_key)?);
                }
            }
        }
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let Some(n) = ctx
            .resolve_id(&id)
            .and_then(|id| ids::parse_crypto_key(&id))
        else {
            not_destroyed.insert(id, set_error("notFound", "no such key", &[]));
            continue;
        };
        match crypto.remove_key(ctx.account, n).await {
            Ok(()) => destroyed.push(id),
            Err(error) => {
                not_destroyed.insert(id, set_error_of(error, "id", ids::crypto_key)?);
            }
        }
    }

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx, KIND_KEY).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armor_has_the_rfc_9580_shape() {
        let text = armor(&[0x99; 100]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "-----BEGIN PGP PUBLIC KEY BLOCK-----");
        assert_eq!(lines[1], "");
        assert!(lines[2..lines.len() - 1].iter().all(|l| l.len() <= 64));
        assert_eq!(*lines.last().unwrap(), "-----END PGP PUBLIC KEY BLOCK-----");
        let body: String = lines[2..lines.len() - 1].concat();
        assert_eq!(STANDARD.decode(body).unwrap(), vec![0x99; 100]);
    }

    #[test]
    fn public_keys_from_clients() {
        let armored = json!(
            "\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDME\n-----END PGP PUBLIC KEY BLOCK-----\n"
        );
        assert_eq!(
            parse_public_key(&armored).unwrap(),
            armored.as_str().unwrap().as_bytes()
        );
        assert_eq!(
            parse_public_key(&json!("AQID\r\nBA==")).unwrap(),
            [1, 2, 3, 4]
        );
        assert!(parse_public_key(&json!("not base64!")).is_none());
        assert!(parse_public_key(&json!("")).is_none());
        assert!(parse_public_key(&json!(5)).is_none());
        assert_eq!(parse_chain(None).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(parse_chain(Some(&json!(["AQ=="]))).unwrap(), vec![vec![1]]);
        assert!(parse_chain(Some(&json!([1]))).is_none());
    }
}
