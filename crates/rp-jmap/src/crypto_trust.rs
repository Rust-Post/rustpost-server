//! `CryptoTrust/get` (docs/crypto.md section 5.8): the S/MIME trust anchors
//! an administrator added, which the webmail uses besides the roots it
//! ships.

use crate::crypto_key::method_error;
use crate::request::{Args, Ctx, MethodResult};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let crypto = ctx.crypto();
    // The state is the policy's revision, which every root change moves.
    let policy = crypto.policy().await.map_err(method_error)?;
    let roots = crypto.trust_roots().await.map_err(method_error)?;
    let list: Vec<Value> = roots
        .iter()
        .map(|root| json!({ "fingerprint": root.fingerprint, "der": STANDARD.encode(&root.der) }))
        .collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": policy.revision.to_string(),
        "list": list,
    }))
}
