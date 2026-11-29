//! `KeyLookup/get` (docs/crypto.md section 5.7): recipients' and signers'
//! keys from every source of section 4.3, for the browser to choose from.

use crate::crypto_api::{Candidate, ContactsStatus, KeyKind, Lookup, LookupSource, RemoteStatus};
use crate::crypto_key::{
    MAX_LOOKUP_ADDRESSES, chain_json, date, kind_name, method_error, parse_kind, public_key_text,
    status_name,
};
use crate::ids;
use crate::peer_key::autocrypt_json;
use crate::request::{Args, Ctx, MethodError, MethodResult, opt_ids, unix_now};
use rp_core::normalize_address;
use serde_json::{Map, Value, json};

/// Fingerprints per call (section 5.7).
pub(crate) const MAX_LOOKUP_FINGERPRINTS: usize = 10;

pub(crate) fn remote_name(status: RemoteStatus) -> &'static str {
    match status {
        RemoteStatus::Found => "found",
        RemoteStatus::NotFound => "notFound",
        RemoteStatus::Error => "error",
        RemoteStatus::RateLimited => "rateLimited",
        RemoteStatus::TooLarge => "tooLarge",
        RemoteStatus::Skipped => "skipped",
        RemoteStatus::Disabled => "disabled",
        RemoteStatus::Cached => "cached",
        RemoteStatus::Forbidden => "forbidden",
    }
}

fn source_name(source: LookupSource) -> &'static str {
    match source {
        LookupSource::Local => "local",
        LookupSource::Peer => "peer",
        LookupSource::Contact => "contact",
        LookupSource::Directory => "directory",
        LookupSource::Wkd => "wkd",
        LookupSource::Vks => "vks",
    }
}

fn candidate_json(candidate: &Candidate, now: i64) -> Value {
    json!({
        "type": kind_name(candidate.kind),
        "source": source_name(candidate.source),
        "peerKeyId": candidate.peer_key.map(ids::peer_key),
        "verified": candidate.verified,
        "fingerprint": candidate.fingerprint,
        "publicKey": public_key_text(candidate.kind, &candidate.public),
        "chain": chain_json(&candidate.chain),
        "userIds": candidate.info.user_ids,
        "status": status_name(candidate.info.status(now)),
        "expiresAt": date(candidate.info.expires_at),
        "canEncrypt": candidate.info.can_encrypt,
        "fetchedAt": date(candidate.fetched_at),
    })
}

/// One `Lookup` object; `key` is `address` or `fingerprint`.
fn lookup_json(key: &str, subject: &str, lookup: &Lookup, now: i64) -> Value {
    let mut object = Map::new();
    object.insert(key.into(), json!(subject));
    object.insert("wkd".into(), json!(remote_name(lookup.wkd)));
    object.insert("vks".into(), json!(remote_name(lookup.vks)));
    object.insert(
        "contacts".into(),
        json!(match lookup.contacts {
            ContactsStatus::Used => "used",
            ContactsStatus::Unavailable => "unavailable",
        }),
    );
    object.insert(
        "autocrypt".into(),
        autocrypt_json(lookup.autocrypt.as_ref()),
    );
    object.insert(
        "candidates".into(),
        lookup
            .candidates
            .iter()
            .map(|c| candidate_json(c, now))
            .collect::<Vec<_>>()
            .into(),
    );
    Value::Object(object)
}

fn is_fingerprint(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let addresses = opt_ids(args, "addresses")?.unwrap_or_default();
    let fingerprints = opt_ids(args, "fingerprints")?.unwrap_or_default();
    if addresses.len() > MAX_LOOKUP_ADDRESSES {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("at most {MAX_LOOKUP_ADDRESSES} addresses per KeyLookup/get"),
        ));
    }
    if fingerprints.len() > MAX_LOOKUP_FINGERPRINTS {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("at most {MAX_LOOKUP_FINGERPRINTS} fingerprints per KeyLookup/get"),
        ));
    }
    if addresses.is_empty() && fingerprints.is_empty() {
        return Err(MethodError::invalid(
            "at least one address or fingerprint is required",
        ));
    }
    let addresses: Vec<String> = addresses.iter().map(|a| normalize_address(a)).collect();
    if let Some(bad) = addresses.iter().find(|a| !rp_mail::valid_address(a)) {
        return Err(MethodError::invalid(format!("{bad} is not an address")));
    }
    let fingerprints: Vec<String> = fingerprints
        .iter()
        .map(|f| f.to_ascii_uppercase())
        .collect();
    if let Some(bad) = fingerprints.iter().find(|f| !is_fingerprint(f)) {
        return Err(MethodError::invalid(format!("{bad} is not a fingerprint")));
    }
    let kinds = match opt_ids(args, "types")? {
        None => vec![KeyKind::OpenPgp, KeyKind::Smime],
        Some(types) => {
            let kinds: Option<Vec<KeyKind>> = types.iter().map(|t| parse_kind(t)).collect();
            match kinds {
                Some(kinds) if !kinds.is_empty() => kinds,
                _ => return Err(MethodError::invalid("types are openpgp and smime")),
            }
        }
    };
    let remote = match args.get("remote") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(remote)) => *remote,
        Some(_) => return Err(MethodError::invalid("remote must be a boolean")),
    };

    let crypto = ctx.crypto();
    let now = unix_now();
    let mut list = Vec::with_capacity(addresses.len() + fingerprints.len());
    if !addresses.is_empty() {
        let found = crypto
            .lookup(ctx.account, &addresses, &kinds, remote)
            .await
            .map_err(method_error)?;
        // In the order asked, whatever order the answers come in.
        for address in &addresses {
            if let Some(lookup) = found.iter().find(|l| l.address == *address) {
                list.push(lookup_json("address", address, lookup, now));
            }
        }
    }
    if !fingerprints.is_empty() {
        let found = crypto
            .lookup_fingerprints(ctx.account, &fingerprints)
            .await
            .map_err(method_error)?;
        for fingerprint in &fingerprints {
            if let Some(lookup) = found
                .iter()
                .find(|l| l.by_fingerprint && l.address == *fingerprint)
            {
                list.push(lookup_json("fingerprint", fingerprint, lookup, now));
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "list": list,
    }))
}
